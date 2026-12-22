#!/usr/bin/env python3
"""Root-owned local installer with a small, authenticated Unix socket API."""

import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import pwd
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


SPEC = importlib.util.spec_from_file_location("setup_v4", pathlib.Path(__file__).with_name("setup-v4.py"))
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)
UPDATE_SPEC = importlib.util.spec_from_file_location("fleet_update", pathlib.Path(__file__).with_name("fleet_update.py"))
fleet_update = importlib.util.module_from_spec(UPDATE_SPEC)
UPDATE_SPEC.loader.exec_module(fleet_update)
CONFIG = pathlib.Path("/etc/wildcontrol/enrollment-service.json")
RUNTIME = pathlib.Path("/run/wildcontrol-enrollment")
SOCKET = RUNTIME / "socket"
MAX_REQUEST = 128 * 1024
KEY_TYPES = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


def connection_fields(data):
    address = setup.host(data.get("host"))
    port = data.get("port")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid SSH port")
    return address, port


def installation_fields(data):
    address, port = connection_fields(data)
    name = setup.identity(data.get("id"))
    tunnel_host = setup.host(data.get("tunnel_host"))
    user = data.get("user", "")
    fingerprint = data.get("fingerprint", "")
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", user):
        raise ValueError("invalid SSH user")
    if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
        raise ValueError("verified SSH fingerprint is required")
    auth = data.get("auth")
    password, private_key, passphrase = (data.get(key, "") for key in ("password", "private_key", "passphrase"))
    for value, maximum in ((password, 4096), (private_key, 65536), (passphrase, 4096)):
        if not isinstance(value, str) or len(value.encode()) > maximum or "\0" in value:
            raise ValueError("invalid SSH credential")
    if any(c in password + passphrase for c in "\r\n"):
        raise ValueError("invalid SSH credential")
    if auth == "password" and password and not private_key and not passphrase:
        pass
    elif auth == "key" and private_key and not password:
        pass
    else:
        raise ValueError("provide SSH password or private key")
    return name, tunnel_host, address, port, user, fingerprint


def scan_host_keys(address, port):
    result = subprocess.run(
        ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", str(port), address],
        capture_output=True, timeout=9, check=False,
    )
    keys = {}
    for line in result.stdout.splitlines():
        fields = line.decode("ascii", errors="ignore").split()
        if len(fields) != 3 or fields[1] not in KEY_TYPES:
            continue
        algorithm, encoded = fields[1:]
        try:
            blob = base64.b64decode(encoded, validate=True)
        except ValueError:
            continue
        if len(blob) > 16384:
            continue
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        keys[fingerprint] = (algorithm, encoded)
    if not keys:
        raise ValueError("SSH host key unavailable")
    return keys


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    stat = path.stat()
    if path.is_symlink() or stat.st_uid != 0 or stat.st_mode & 0o077:
        raise ValueError("insecure installer storage")


def secret_fd(value):
    fd = os.memfd_create("wildcontrol-ssh", os.MFD_CLOEXEC)
    os.fchmod(fd, 0o600)
    with os.fdopen(os.dup(fd), "wb") as file:
        file.write(value.encode())
    os.lseek(fd, 0, os.SEEK_SET)
    return fd, f"/proc/{os.getpid()}/fd/{fd}"


def bootstrap(data, cluster, architectures=("linux/amd64", "linux/arm64")):
    name, tunnel_host, address, port, user, fingerprint = installation_fields(data)
    remote_architectures = {"linux/amd64": "'Linux x86_64'", "linux/arm64": "'Linux aarch64'"}
    allowed = "|".join(remote_architectures[arch] for arch in architectures if arch in remote_architectures)
    if not allowed:
        raise ValueError("no supported installation architecture")
    # Check the target and privilege before authorizing a persistent key.
    preflight = (
        'if [ "$(id -u)" -ne 0 ]; then sudo -n true || exit 4; fi; '
        f'case "$(uname -sm)" in {allowed}) ;; *) exit 4 ;; esac; '
    )
    alias = "wp-managed-" + hashlib.sha256(f"{cluster}/{name}".encode()).hexdigest()[:24]
    directory = setup.MANAGED_SSH_DIR / alias
    private_directory(setup.MANAGED_SSH_DIR)
    private_directory(directory)
    metadata = dict(id=name, tunnel_host=tunnel_host, host=address, port=port, user=user, fingerprint=fingerprint)
    record = directory / "identity.json"
    if record.exists() and setup.load(record) != metadata:
        raise ValueError("existing managed SSH identity has different server details")
    keys = scan_host_keys(address, port)
    if fingerprint not in keys:
        raise ValueError("SSH host key does not match verified fingerprint")
    algorithm, encoded = keys[fingerprint]
    key_host = address if port == 22 else f"[{address}]:{port}"
    known_hosts = directory / "known_hosts"
    known_hosts.write_text(f"{key_host} {algorithm} {encoded}\n")
    known_hosts.chmod(0o600)
    setup.write(record, metadata)
    key = directory / "id_ed25519"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", alias, "-f", str(key)], check=True, timeout=15)
    key.with_suffix(".pub").chmod(0o600)
    config = directory / "config"
    config.write_text(
        f"Host {alias}\n    HostName {address}\n    Port {port}\n    User {user}\n"
        f"    IdentityFile {key}\n    UserKnownHostsFile {known_hosts}\n"
        "    GlobalKnownHostsFile /dev/null\n    IdentitiesOnly yes\n    IdentityAgent none\n"
        "    StrictHostKeyChecking yes\n    UpdateHostKeys no\n    ForwardAgent no\n"
        "    RequestTTY no\n    ServerAliveInterval 15\n    ServerAliveCountMax 3\n"
    )
    config.chmod(0o600)
    flags = setup.ssh_flags(alias)
    existing = subprocess.run(["ssh", *flags, alias, preflight + "true"], timeout=20,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if existing.returncode == 0:
        return alias
    if existing.returncode == 4:
        existing.check_returncode()
    # Only the generated public management key crosses SSH stdin. The original
    # credential lives in anonymous memory and is inaccessible to the Controller.
    command = (
        'set -eu; ' + preflight + 'umask 077; mkdir -p "$HOME/.ssh"; chmod 700 "$HOME/.ssh"; '
        'test ! -L "$HOME/.ssh/authorized_keys"; touch "$HOME/.ssh/authorized_keys"; '
        'chmod 600 "$HOME/.ssh/authorized_keys"; IFS= read -r key; '
        'grep -Fxq -- "$key" "$HOME/.ssh/authorized_keys" || '
        'printf "\\n%s\\n" "$key" >> "$HOME/.ssh/authorized_keys"'
    )
    public_key = setup.managed_ssh_authorization(alias)["key"] + "\n"
    with tempfile.TemporaryDirectory(dir=RUNTIME, prefix="bootstrap-") as tmp:
        askpass = pathlib.Path(tmp) / "askpass"
        askpass.write_text('#!/bin/sh\nexec /bin/cat "$WILDCONTROL_SECRET_FD"\n')
        askpass.chmod(0o700)
        secret, secret_path = secret_fd(data["password"] if data["auth"] == "password" else data.get("passphrase", ""))
        private = None
        try:
            env = dict(os.environ, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force",
                       DISPLAY="wildcontrol", WILDCONTROL_SECRET_FD=secret_path)
            args = ["ssh", "-F", "/dev/null", "-p", str(port), "-l", user,
                    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}",
                    "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
                    "-o", "ConnectTimeout=10", "-o", "NumberOfPasswordPrompts=1",
                    "-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-o", "RequestTTY=no"]
            if data["auth"] == "password":
                args += ["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"]
            else:
                private, private_path = secret_fd(data["private_key"].rstrip() + "\n")
                args += ["-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes", "-i", private_path]
            subprocess.run([*args, address, command], input=public_key, text=True, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=35)
        finally:
            os.close(secret)
            if private is not None:
                os.close(private)
    subprocess.run(["ssh", *flags, alias, "true"], check=True, timeout=20, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return alias


RESULTS = {
    2: "Invalid server details, duplicate server or another enrollment in progress.",
    3: "SSH authentication or host key verification failed. Check the trusted fingerprint and credentials.",
    4: "SSH privilege or architecture check failed, or a matching release archive is unavailable.",
    5: "Agent installation or heartbeat verification failed. Retry with the same server details.",
}


def install(data):
    """Run in a separate process with a bounded lifetime and no credential logs."""
    config = setup.load(CONFIG)
    plan = pathlib.Path(config["plan"])
    name, tunnel_host, *_ = installation_fields(data)
    pending = plan / ".onboarding"
    with setup.fleet_lock(plan):
        try:
            cfg, api = setup.api_client(plan)
            unfinished = pending / name / "join.json"
            if any(n["id"] == name for n in cfg["hosts"]):
                return 2
            if not unfinished.is_file() and any(n["id"] == name for n in api("/v1/nodes")):
                return 2
        except Exception:
            return 2
        try:
            archives = {}
            for architecture, path in config["archives"].items():
                archive = pathlib.Path(path)
                if setup.archive_metadata(archive)[0] != architecture:
                    return 4
                archives[architecture] = archive
            if not archives:
                return 4
        except Exception:
            return 4
        try:
            alias = bootstrap(data, cfg["cluster"], archives)
        except subprocess.CalledProcessError as error:
            return 4 if error.returncode == 4 else 3
        except Exception:
            return 3
        finally:
            for field in ("password", "private_key", "passphrase"):
                data.pop(field, None)
        try:
            architecture = setup.ssh_architectures([{"id": name, "ssh": alias}])[name]
            archive = archives[architecture]
        except Exception:
            return 4
        try:
            if unfinished.is_file():
                record = setup.load(unfinished)
                if (record["node"]["ssh"], record["address"]) != (alias, tunnel_host):
                    return 2
            nodes = api("/v1/nodes")
            if unfinished.is_file() and any(n["id"] == name for n in nodes):
                code = name
            else:
                code = api("/v1/onboarding", {"id": name, "tunnel_host": tunnel_host, "ssh": alias})["code"]
            with tempfile.TemporaryDirectory(dir=RUNTIME, prefix="selection-") as tmp:
                selection = pathlib.Path(tmp) / "selection.json"
                setup.enrollment_prepare(plan, selection, code=code)
                setup.enrollment_deploy(plan, selection, archive)
        except Exception:
            return 5
    return 0


class Service:
    def __init__(self):
        self.jobs = []
        self.lock = threading.Lock()

    def worker(self, data, job):
        process = None
        result = 5
        error = ""
        try:
            process = subprocess.Popen([sys.executable, "-I", "-B", __file__, "--install"], stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            with process.stdin:
                process.stdin.write(json.dumps(data).encode())
            data.clear()
            result = process.wait(timeout=1200)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            error = "Installation timed out. Retry with the same server details."
        except Exception:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            error = "Installer unavailable."
        finally:
            data.clear()
            with self.lock:
                job.update(state="succeeded" if result == 0 else "failed",
                           result="" if result == 0 else error or RESULTS.get(result, RESULTS[5]))

    def dispatch(self, request):
        action = request.get("action")
        if action == "update_status":
            return 200, {"available": True, "job": fleet_update.status()}
        if action == "update_check":
            try:
                return 200, fleet_update.check()
            except Exception:
                return 400, "Unable to check verified releases. Check network access or wait for the active update."
        if action == "update_start":
            with self.lock:
                if any(j["state"] == "installing" for j in self.jobs):
                    return 409, "An installation is already in progress."
                try:
                    return 202, fleet_update.launch(request.get("tag", ""))
                except Exception:
                    return 400, "Update could not start. Check the release and ensure no fleet operation is active."
        if action == "status":
            with self.lock:
                return 200, {"available": True, "jobs": [dict(j) for j in self.jobs]}
        if action == "host_key":
            try:
                keys = scan_host_keys(*connection_fields(request))
            except (ValueError, OSError, subprocess.SubprocessError):
                return 400, "Unable to read SSH host keys."
            return 200, {"keys": [{"algorithm": key[0], "fingerprint": fp} for fp, key in keys.items()]}
        if action != "install":
            return 400, "Invalid installer action."
        try:
            name, *_ = installation_fields(request)
        except ValueError:
            return 400, "Invalid installation details."
        with self.lock:
            if fleet_update.status()["state"] in fleet_update.ACTIVE:
                return 409, "A fleet update is already in progress."
            if any(j["state"] == "installing" for j in self.jobs):
                return 409, "An installation is already in progress."
            job = {"id": name, "state": "installing", "result": "", "started": int(time.time())}
            self.jobs = [job, *self.jobs[:31]]
            threading.Thread(target=self.worker, args=(request, job), daemon=True).start()
            return 202, dict(job)

    def serve(self):
        uid = pwd.getpwnam("wildcontrol-controller").pw_uid
        SOCKET.unlink(missing_ok=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(SOCKET))
            SOCKET.chmod(0o660)
            listener.listen(8)
            while True:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(12)
                    try:
                        _, peer, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        if peer != uid:
                            continue
                        with conn.makefile("rb") as stream:
                            raw = stream.readline(MAX_REQUEST + 1)
                        if len(raw) > MAX_REQUEST or not raw.endswith(b"\n"):
                            raise ValueError("invalid request")
                        request = json.loads(raw)
                        if not isinstance(request, dict):
                            raise ValueError("invalid request")
                        status, data = self.dispatch(request)
                        reply = dict(status=status, data=data) if status < 400 else dict(status=status, error=data)
                        conn.sendall(json.dumps(reply).encode() + b"\n")
                    except (ValueError, OSError, TimeoutError):
                        continue


if __name__ == "__main__":
    os.umask(0o077)
    if CONFIG.is_symlink() or CONFIG.stat().st_uid != 0 or CONFIG.stat().st_mode & 0o077:
        sys.exit(2)
    if sys.argv[1:] == ["--install"]:
        try:
            sys.exit(install(json.load(sys.stdin)))
        except Exception:
            sys.exit(2)
    Service().serve()
