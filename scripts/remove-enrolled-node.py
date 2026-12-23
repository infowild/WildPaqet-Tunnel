#!/usr/bin/env python3
"""Remote half of a verified leaf-node cleanup. Request arrives on SSH stdin."""

import base64
import hashlib
import json
import os
import pathlib
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile


ETC = pathlib.Path("/etc/wildcontrol")
BIN = pathlib.Path("/usr/local/libexec/wildpaqet")
UNITS = pathlib.Path("/etc/systemd/system")
CLEANUP_MARKER = pathlib.Path("/var/lib/wildcontrol-node-cleanup.json")


def read_private(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise ValueError("unexpected configuration file")
    return json.loads(path.read_text())


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def owns_installation(request):
    if any((ETC / name).exists() for name in ("controller.json", "enrollment-service.json")) or any(
        (UNITS / name).exists() for name in ("wildcontrol-controller.service", "wildcontrol-enrollment.service", "wildcontrol-lb.service")
    ):
        raise ValueError("target is a management server")
    verified = False
    expected = {key: request[key] for key in ("id", "agent_digest", "ca_digest")}
    if CLEANUP_MARKER.exists() or CLEANUP_MARKER.is_symlink():
        if read_private(CLEANUP_MARKER) != expected or CLEANUP_MARKER.stat().st_mode & 0o077:
            raise ValueError("unfinished cleanup belongs to another server")
        verified = True
    agent = ETC / "agent.json"
    if agent.exists() or agent.is_symlink():
        cfg = read_private(agent)
        if cfg.get("id") != request["id"] or digest(cfg.get("token", "")) != request["agent_digest"]:
            raise ValueError("agent does not belong to this enrollment")
        verified = True
    probe = ETC / "probe-server.json"
    if probe.exists() or probe.is_symlink():
        if digest(read_private(probe).get("token", "")) != request["probe_digest"]:
            raise ValueError("probe does not belong to this enrollment")
        verified = True
    ca = ETC / "fleet-ca.crt"
    if ca.exists() or ca.is_symlink():
        if ca.is_symlink() or hashlib.sha256(ca.read_bytes()).hexdigest() != request["ca_digest"]:
            raise ValueError("fleet certificate differs")
    marker = ETC / "managed-ssh.json"
    if marker.exists() or marker.is_symlink():
        if not request["authorization"] or read_private(marker) != request["authorization"]:
            raise ValueError("management key belongs to a different enrollment")
        verified = True
    ownership = ETC / "node-ownership.json"
    if ownership.exists() or ownership.is_symlink():
        if read_private(ownership) != expected:
            raise ValueError("installation ownership differs")
        verified = True
    artifacts = (ETC, BIN, pathlib.Path("/var/lib/wildcontrol-agent"),
                 UNITS / "wildcontrol-agent.service", UNITS / "wildcontrol-probe.service")
    present = any(path.exists() or path.is_symlink() for path in artifacts)
    if present and not verified:
        raise ValueError("unidentified WildControl files on target")
    return present


def remove_key(authorization):
    if not authorization:
        return
    try:
        account = pwd.getpwnam(authorization["user"])
    except KeyError:
        return
    # Work with this SSH account's privileges so a user-controlled home cannot
    # cause root to replace files outside that account.
    os.initgroups(account.pw_name, account.pw_gid)
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    path = pathlib.Path(account.pw_dir) / ".ssh/authorized_keys"
    if path.parent.is_symlink():
        raise ValueError("unsafe SSH authorization directory")
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("unsafe authorized_keys file")
            lines = source.readlines()
    except FileNotFoundError:
        return
    key_type, blob = authorization["key"].split()[1:3]
    def matches(line):
        try:
            fields = shlex.split(line.decode(), comments=False)
        except (ValueError, UnicodeError):
            return False
        # The same dedicated key may have acquired different options or a
        # comment. Preserve every other authorized public key.
        start = 0 if fields and fields[0] == key_type else 1
        return fields[start:start+2] == [key_type, blob]
    remaining = [line for line in lines if not matches(line)]
    if remaining != lines:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staged:
            temporary = pathlib.Path(staged.name)
            try:
                staged.writelines(remaining)
                staged.flush()
                os.fsync(staged.fileno())
                temporary.chmod(0o600)
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
    if any(matches(line) for line in path.read_bytes().splitlines()):
        raise ValueError("management key remains")


def remove_uploads(uploads):
    for value in uploads:
        if not isinstance(value, str) or not re.fullmatch(r"/tmp/wild-v4-[A-Za-z0-9]{8}", value):
            raise ValueError("invalid recorded upload directory")
        path = pathlib.Path(value)
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_dir() or path.resolve() != path or os.path.ismount(path):
                raise ValueError("unsafe recorded upload directory")
            subprocess.run(["rm", "-rf", "--one-file-system", "--", value], check=True)
            if path.exists() or path.is_symlink():
                raise ValueError("recorded upload remains")


def main(request):
    if os.geteuid() != 0:
        return 64
    action = request["action"]
    if action in ("inspect", "verify", "uninstall"):
        try:
            installed = owns_installation(request)
            if action == "verify" and (not installed or not (ETC / "agent.json").is_file()):
                return 61
        except (OSError, ValueError, KeyError, TypeError):
            return 61
        if action == "uninstall" and installed:
            if not CLEANUP_MARKER.exists():
                # Keep ownership proof outside the paths removed by the V4
                # uninstaller, so interrupted cleanup can be retried safely.
                with os.fdopen(os.open(CLEANUP_MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as marker:
                    json.dump({key: request[key] for key in ("id", "agent_digest", "ca_digest")}, marker)
                    marker.flush()
                    os.fsync(marker.fileno())
            with tempfile.TemporaryDirectory(prefix="wildcontrol-cleanup-") as temporary:
                script = pathlib.Path(temporary) / "uninstall-v4.sh"
                script.write_bytes(base64.b64decode(request["uninstaller"], validate=True))
                result = subprocess.run(["bash", str(script), "--apply", "--preserve-management-key"],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if result.returncode != 0:
                    return 62
            if owns_installation(request):
                return 62
        if action == "uninstall":
            try:
                remove_uploads(request.get("uploads", []))
            except (OSError, ValueError, subprocess.SubprocessError):
                return 62
            CLEANUP_MARKER.unlink(missing_ok=True)
    elif action == "check_key":
        pass
    elif action == "key":
        try:
            remove_key(request["authorization"])
        except (OSError, ValueError, KeyError, TypeError):
            return 63
    else:
        return 65
    print("WILDCONTROL_CLEANUP_CONFIRMED", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(json.load(sys.stdin)))
