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
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error


SPEC = importlib.util.spec_from_file_location("setup_v4", pathlib.Path(__file__).with_name("setup-v4.py"))
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)
UPDATE_SPEC = importlib.util.spec_from_file_location("fleet_update", pathlib.Path(__file__).with_name("fleet_update.py"))
fleet_update = importlib.util.module_from_spec(UPDATE_SPEC)
UPDATE_SPEC.loader.exec_module(fleet_update)
CONFIG = pathlib.Path("/etc/wildcontrol/enrollment-service.json")
RUNTIME = pathlib.Path("/run/wildcontrol-enrollment")
SYSTEMD_UNITS = pathlib.Path("/etc/systemd/system")
ASKPASS = pathlib.Path(__file__).resolve().with_name("ssh-askpass.sh")
REMOTE_CLEANUP = pathlib.Path(__file__).resolve().with_name("remove-enrolled-node.py")
SOCKET = RUNTIME / "socket"
MAX_REQUEST = 128 * 1024
KEY_TYPES = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


class SSHFailure(ValueError):
    """A bounded diagnostic safe to return to the panel, including on retries."""

    def __init__(self, category, phase, message, *, timed_out=False):
        super().__init__(message)
        self.category = category
        self.phase = phase
        self.timed_out = timed_out

    def diagnostic(self):
        phase = self.phase.replace("_", " ").capitalize()
        return {"category": self.category, "phase": self.phase, "result": f"{phase}: {self}"}


def ssh_failure(phase, stderr, returncode, auth="key"):
    # Remote banners and command output can contain arbitrary text. Recognize
    # OpenSSH errors without returning any raw output, paths or credentials.
    if isinstance(stderr, bytes):
        stderr = stderr.decode(errors="replace")
    error = (stderr or "").lower()
    if "ssh_askpass:" in error or "cat: /proc/" in error:
        return SSHFailure("ssh_askpass", phase, "The local SSH credential helper could not execute or read protected memory.")
    timeouts = ("connection timed out", "operation timed out", "connection timeout", "timed out during banner exchange")
    network_errors = (
        (("could not resolve hostname", "getaddrinfo", "name or service not known", "temporary failure in name resolution"), "DNS resolution failed."),
        (("connection refused",), "TCP connection refused by the SSH endpoint."),
        (timeouts, "SSH connection timed out."),
        (("no route to host", "network is unreachable", "host is unreachable"), "SSH host or network is unreachable."),
        (("connection reset", "connection closed", "broken pipe"), "SSH connection was reset or closed."),
    )
    if phase == "host_key_scan" and "host key verification failed" in error:
        return SSHFailure("host_key", phase, "SSH responded, but no supported host key could be read.")
    if any(message in error for message in ("host key verification failed", "remote host identification has changed", "offending ", "no matching host key type found")):
        return SSHFailure("fingerprint", phase, "SSH host key verification failed. Verify the server fingerprint and host key algorithm.")
    if any(message in error for message in ("incorrect passphrase", "bad passphrase", "incorrect password supplied to decrypt private key")):
        return SSHFailure("private_key", phase, "The private key could not be decrypted with the supplied passphrase.")
    if any(message in error for message in ("load key", "error in libcrypto", "invalid format", "bad permissions", "no mutual signature algorithm")):
        return SSHFailure("private_key", phase, "SSH could not load or use the private key. Check its format, passphrase and supported algorithm.")
    if (returncode == 255 or "permission denied (" in error) and any(message in error for message in ("permission denied", "authentication failed", "no supported authentication methods", "no authentication methods available", "too many authentication failures")):
        if auth == "password":
            return SSHFailure("password", phase, "SSH password authentication was rejected. Check the username, password and server password authentication policy.")
        return SSHFailure("public_key", phase, "SSH public-key authentication was rejected. Check the authorized key and server public-key authentication policy.")
    if any(message in error for message in ("remote port forwarding failed", "administratively prohibited", "remote forward failure")):
        return SSHFailure("ssh_forwarding", phase, "SSH remote port forwarding failed. Check the server forwarding policy and requested listener.")
    for patterns, message in network_errors:
        if any(pattern in error for pattern in patterns):
            return SSHFailure("network", phase, message, timed_out=returncode == 255 and patterns == timeouts)
    if any(message in error for message in ("no matching", "protocol mismatch", "invalid ssh", "kex_exchange_identification", "banner exchange")):
        return SSHFailure("ssh_protocol", phase, "SSH protocol negotiation failed. Check the SSH service and supported algorithms.")
    if phase == "management_link" and returncode == 0:
        return SSHFailure("ssh_forwarding", phase, "The SSH management connection exited before its forwarded listener became ready.")
    return SSHFailure("ssh_command", phase, f"SSH command failed (exit {returncode}). Check the SSH server log for this stage.")


def ssh_command(args, phase, timeout, *, capture_stdout=False, **kwargs):
    env = dict(kwargs.pop("env", os.environ), LC_ALL="C")
    try:
        return subprocess.run(args, stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL, stderr=subprocess.PIPE,
                              text=True, errors="replace", env=env, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        raise SSHFailure("network", phase, "SSH operation timed out.", timed_out=True) from None
    except OSError:
        raise SSHFailure("ssh_client", phase, "Unable to start the local SSH client.") from None


def bootstrap_failure(result, phase, auth="key"):
    # These exit codes belong to the fixed remote bootstrap/verification scripts.
    if result.returncode == 4:
        return SSHFailure("architecture", "preflight", "The remote Linux architecture has no matching release archive.")
    if result.returncode == 40:
        return SSHFailure("privilege", "preflight", "The SSH user requires root or non-interactive sudo access.")
    if result.returncode == 41:
        return SSHFailure("public_key_registration", phase, "The remote .ssh directory or authorized_keys file is unsafe or inaccessible.")
    if result.returncode == 42:
        return SSHFailure("public_key_registration", phase, "Could not create, secure or write the remote authorized_keys file.")
    if result.returncode == 43:
        return SSHFailure("public_key_registration", phase, "The exact management public key was not found in remote authorized_keys.")
    return ssh_failure(phase, result.stderr, result.returncode, auth)


def confirm_key_command(result, phase, marker, auth="key"):
    if result.returncode != 0:
        raise bootstrap_failure(result, phase, auth)
    if marker not in result.stdout.splitlines():
        raise SSHFailure("public_key_registration", phase, "The remote SSH command did not confirm the management key in authorized_keys.")


def verify_management_key(args, public_key, marker, *, allow_unregistered=False):
    phase = "key_verification"
    for attempt in range(2):
        try:
            result = ssh_command(args, phase, 20, input=public_key, capture_stdout=True)
            if allow_unregistered and result.returncode == 43:
                return False
            confirm_key_command(result, phase, marker)
            return True
        except SSHFailure as failure:
            if allow_unregistered and failure.category == "public_key":
                return False
            if not failure.timed_out:
                raise
            if attempt:
                raise SSHFailure("network", phase, "SSH timed out twice. Check that the Controller can reach the configured SSH host and port.") from None
            time.sleep(1)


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
    try:
        result = subprocess.run(
            ["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa,rsa", "-p", str(port), address],
            capture_output=True, timeout=7, check=False, env=dict(os.environ, LC_ALL="C"),
        )
    except subprocess.TimeoutExpired:
        result = subprocess.CompletedProcess([], 1, b"", b"")
    except OSError:
        raise SSHFailure("ssh_client", "host_key_scan", "Unable to start ssh-keyscan.") from None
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
        reason = ssh_failure("host_key_scan", result.stderr, result.returncode)
        if reason.category == "network":
            raise reason
        # ssh-keyscan often returns no diagnostic for an unreachable endpoint.
        # Probe with strict verification and no identities or authentication.
        probe = ssh_command(["ssh", "-F", "/dev/null", "-p", str(port), "-o", "BatchMode=yes",
                             "-o", "ConnectTimeout=3", "-o", "StrictHostKeyChecking=yes",
                             "-o", "UserKnownHostsFile=/dev/null", "-o", "GlobalKnownHostsFile=/dev/null",
                             "-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no",
                             "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                             address, "true"], "host_key_scan", 4)
        reason = ssh_failure("host_key_scan", probe.stderr, probe.returncode)
        if reason.category in ("network", "ssh_protocol", "host_key", "fingerprint", "ssh_client"):
            raise reason
        raise SSHFailure("host_key", "host_key_scan", "No supported SSH host key was returned by the endpoint.")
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


def check_askpass():
    """Verify the installed executable and anonymous-memory access before login."""
    try:
        info = ASKPASS.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077 or not info.st_mode & stat.S_IXUSR:
            raise ValueError("insecure credential helper")
        # Use an unrelated probe so a local execution failure cannot be reported
        # as a wrong password or consume an authentication attempt on the host.
        probe = "wildcontrol-askpass-check"
        fd, path = secret_fd(probe)
        try:
            result = subprocess.run([str(ASKPASS)], input=b"", capture_output=True, timeout=5,
                                    env=dict(os.environ, WILDCONTROL_SECRET_FD=path))
        finally:
            os.close(fd)
        if result.returncode != 0 or result.stdout != probe.encode():
            raise ValueError("credential helper probe failed")
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SSHFailure("ssh_askpass", "credential_helper",
                         "Local SSH credential helper unavailable. Check the installed helper, permissions and executable mount.") from None
    return ASKPASS


def bootstrap(data, cluster, architectures=("linux/amd64", "linux/arm64")):
    name, tunnel_host, address, port, user, fingerprint = installation_fields(data)
    remote_architectures = {"linux/amd64": "'Linux x86_64'", "linux/arm64": "'Linux aarch64'"}
    allowed = "|".join(remote_architectures[arch] for arch in architectures if arch in remote_architectures)
    if not allowed:
        raise ValueError("no supported installation architecture")
    # Check the target and privilege before authorizing a persistent key.
    preflight = (
        'if [ "$(id -u)" -ne 0 ]; then sudo -n true || exit 40; fi; '
        f'case "$(uname -sm)" in {allowed}) ;; *) exit 4 ;; esac; '
    )
    alias = "wp-managed-" + hashlib.sha256(f"{cluster}/{name}".encode()).hexdigest()[:24]
    directory = setup.MANAGED_SSH_DIR / alias
    private_directory(setup.MANAGED_SSH_DIR)
    private_directory(directory)
    metadata = dict(id=name, tunnel_host=tunnel_host, host=address, port=port, user=user, fingerprint=fingerprint)
    record = directory / "identity.json"
    if record.exists() and setup.load(record) != metadata:
        raise SSHFailure("identity", "host_key_scan", "Existing managed SSH identity belongs to different server details. Use the original details and verified fingerprint.")
    keys = scan_host_keys(address, port)
    if fingerprint not in keys:
        raise SSHFailure("fingerprint", "host_key_scan", "SSH host key does not match the verified fingerprint.")
    algorithm, encoded = keys[fingerprint]
    key_host = address if port == 22 else f"[{address}]:{port}"
    known_hosts = directory / "known_hosts"
    known_hosts.write_text(f"{key_host} {algorithm} {encoded}\n")
    known_hosts.chmod(0o600)
    setup.write(record, metadata)
    key = directory / "id_ed25519"
    authorization_state = directory / "authorization-state.json"
    existing_key = key.exists()
    if not existing_key:
        setup.write(authorization_state, {"state": "not_registered"})
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", alias, "-f", str(key)], check=True, timeout=15)
    key.with_suffix(".pub").chmod(0o600)
    config = directory / "config"
    config.write_text(
        f"Host {alias}\n    HostName {address}\n    Port {port}\n    User {user}\n"
        f"    IdentityFile {key}\n    UserKnownHostsFile {known_hosts}\n"
        "    GlobalKnownHostsFile /dev/null\n    IdentitiesOnly yes\n    IdentityAgent none\n"
        "    PreferredAuthentications publickey\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n"
        "    StrictHostKeyChecking yes\n    UpdateHostKeys no\n    ForwardAgent no\n"
        "    RequestTTY no\n    ServerAliveInterval 15\n    ServerAliveCountMax 3\n"
    )
    config.chmod(0o600)
    flags = setup.ssh_flags(alias)
    public_key = setup.managed_ssh_authorization(alias)["key"] + "\n"
    # Check the exact authorization line using a fresh, public-key-only,
    # BatchMode SSH session after registration or when resuming an existing key.
    safe_path = (
        'if [ -L "$HOME/.ssh" ] || [ -L "$HOME/.ssh/authorized_keys" ]; then exit 41; fi; '
    )
    verify_key = (
        'test -f "$HOME/.ssh/authorized_keys" || exit 43; '
        'IFS= read -r key || exit 43; '
        'grep -Fxq -- "$key" "$HOME/.ssh/authorized_keys" || exit 43; '
    )
    verified_marker = "WILDCONTROL_KEY_VERIFIED"
    registered_marker = "WILDCONTROL_KEY_REGISTERED"
    verification = ["ssh", *flags, alias, "set -eu; " + preflight + safe_path + verify_key + f"printf '%s\\n' {verified_marker}"]
    if existing_key and verify_management_key(verification, public_key, verified_marker, allow_unregistered=True):
        setup.write(authorization_state, {"state": "registered"})
        return alias
    # Only the generated public management key crosses SSH stdin. The original
    # credential lives in anonymous memory and is inaccessible to the Controller.
    command = (
        'set -eu; ' + preflight + safe_path + 'umask 077; '
        'mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" || exit 42; '
        'if [ -e "$HOME/.ssh/authorized_keys" ] && [ ! -f "$HOME/.ssh/authorized_keys" ]; then exit 41; fi; '
        'touch "$HOME/.ssh/authorized_keys" && chmod 600 "$HOME/.ssh/authorized_keys" || exit 42; '
        'IFS= read -r key || exit 42; '
        'grep -Fxq -- "$key" "$HOME/.ssh/authorized_keys" || '
        'printf "\\n%s\\n" "$key" >> "$HOME/.ssh/authorized_keys" || exit 42; '
        'grep -Fxq -- "$key" "$HOME/.ssh/authorized_keys" || exit 43; '
        f"printf '%s\\n' {registered_marker}"
    )
    # /run can be mounted noexec. The helper is installed in the private
    # executable directory, independently of the runtime and credential files.
    askpass = check_askpass()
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
            # Validate key decoding locally. OpenSSH can reject an offered
            # public key without attempting to decrypt the private key, and
            # some clients otherwise report incorrect passphrases as a
            # generic authentication failure.
            checked = ssh_command(["ssh-keygen", "-y", "-f", private_path], "private_key_validation", 15,
                                  env=env, stdin=subprocess.DEVNULL)
            if checked.returncode != 0:
                reason = ssh_failure("private_key_validation", checked.stderr, checked.returncode)
                if reason.category in ("private_key", "ssh_askpass"):
                    raise reason
                raise SSHFailure("private_key", "private_key_validation", "The supplied SSH private key could not be decoded. Check its format and passphrase.")
            args += ["-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes", "-i", private_path]
        previous = setup.load(authorization_state).get("state") if authorization_state.is_file() else "unknown"
        setup.write(authorization_state, {"state": "registration_started"})
        registered = ssh_command([*args, address, command], "key_registration", 35,
                                 input=public_key, env=env, capture_stdout=True)
        if registered.returncode != 0 and previous == "not_registered":
            reason = bootstrap_failure(registered, "key_registration", data["auth"])
            if reason.category in ("password", "public_key", "private_key", "fingerprint", "architecture", "privilege") or registered.returncode == 41:
                setup.write(authorization_state, {"state": "not_registered"})
        confirm_key_command(registered, "key_registration", registered_marker, data["auth"])
        setup.write(authorization_state, {"state": "registered"})
    finally:
        os.close(secret)
        if private is not None:
            os.close(private)
    verify_management_key(verification, public_key, verified_marker)
    return alias


RESULTS = {
    2: "Invalid server details, duplicate server or another enrollment in progress.",
    3: "Unable to prepare the local managed SSH identity.",
    4: "SSH privilege or architecture check failed, or a matching release archive is unavailable.",
    5: "Agent installation or heartbeat verification failed. Retry with the same server details.",
}


def install(data, report=lambda failure: None):
    """Run in a separate process with a bounded lifetime and no credential logs."""
    config = setup.load(CONFIG)
    plan = pathlib.Path(config["plan"])
    name, tunnel_host, *_ = installation_fields(data)
    pending = plan / ".onboarding"
    with setup.fleet_lock(plan):
        if (pending / ".deletions" / (name + ".json")).is_file():
            report(SSHFailure("cleanup_pending", "preflight", "Complete the existing server cleanup before enrolling this ID again."))
            return 2
        try:
            cfg, api = setup.api_client(plan)
            unfinished = pending / name / "join.json"
            if any(n["id"] == name for n in cfg["hosts"]):
                report(SSHFailure("duplicate_server", "preflight", "This server ID is already in the private fleet plan."))
                return 2
            if not unfinished.is_file() and any(n["id"] == name for n in api("/v1/nodes")):
                report(SSHFailure("duplicate_server", "preflight", "This server ID is already registered on the Controller."))
                return 2
            if unfinished.is_file():
                prior = setup.load(unfinished)
                expected_alias = "wp-managed-" + hashlib.sha256(f"{cfg['cluster']}/{name}".encode()).hexdigest()[:24]
                manual_target = f"{data['user']}@{data['host']}"
                if prior["address"] != tunnel_host or prior["node"]["ssh"] not in (expected_alias, manual_target):
                    report(SSHFailure("unfinished_enrollment", "preflight", "An unfinished enrollment has different SSH details. Remove it before retrying this ID."))
                    return 2
        except Exception:
            report(SSHFailure("controller", "preflight", "Could not inspect the private fleet and existing Controller registrations."))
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
        except SSHFailure as failure:
            report(failure)
            return 4 if failure.category in ("privilege", "architecture") else 3
        except Exception:
            return 3
        finally:
            for field in ("password", "private_key", "passphrase"):
                data.pop(field, None)
        try:
            architecture = setup.ssh_architectures([{"id": name, "ssh": alias}])[name]
            archive = archives[architecture]
        except subprocess.CalledProcessError as error:
            if error.returncode == 2:
                report(SSHFailure("privilege", "preflight", "The SSH user requires root or non-interactive sudo access."))
            else:
                report(ssh_failure("preflight", error.stderr, error.returncode))
            return 4
        except Exception:
            return 4
        try:
            if unfinished.is_file():
                record = setup.load(unfinished)
                if (record["node"]["ssh"], record["address"]) != (alias, tunnel_host):
                    # The original direct SSH account and the pinned managed
                    # identity were already matched above. Adopt the latter so
                    # a manual attempt can resume through the panel.
                    profile_path = unfinished.parent / "profile/profile.json"
                    if profile_path.is_file():
                        profile = setup.load(profile_path)
                        authorization = setup.managed_ssh_authorization(alias)
                        if profile.get("managed_ssh_authorization") not in (None, authorization):
                            report(SSHFailure("unfinished_enrollment", "preflight", "Unfinished profile has a different management key; clean it up first."))
                            return 2
                        profile["managed_ssh_authorization"] = authorization
                        setup.write(profile_path, profile)
                    if record.get("relay"):
                        remove_management_link(name)
                    record["node"]["ssh"] = alias
                    setup.write(unfinished, record)
            nodes = api("/v1/nodes")
            if unfinished.is_file() and any(n["id"] == name for n in nodes):
                code = name
            else:
                code = api("/v1/onboarding", {"id": name, "tunnel_host": tunnel_host, "ssh": alias})["code"]
            with tempfile.TemporaryDirectory(dir=RUNTIME, prefix="selection-") as tmp:
                selection = pathlib.Path(tmp) / "selection.json"
                setup.enrollment_prepare(plan, selection, code=code)
                setup.enrollment_deploy(plan, selection, archive)
        except subprocess.CalledProcessError as error:
            command = pathlib.Path(error.cmd[0]).name
            if command in ("ssh", "scp"):
                phase = "management_link" if "-R" in error.cmd else "file_transfer" if command == "scp" else "agent_deployment"
                report(ssh_failure(phase, error.stderr, error.returncode))
            return 5
        except subprocess.TimeoutExpired:
            report(SSHFailure("network", "file_transfer", "The SSH file transfer timed out. Retry the installation after checking network connectivity."))
            return 5
        except Exception:
            return 5
    return 0


def protected_tree(path):
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
        raise ValueError("unsafe private fleet storage")
    if os.path.ismount(path) or any(os.path.ismount(pathlib.Path(parent) / child) for parent, children, _ in os.walk(path) for child in children):
        raise ValueError("mounted storage in private fleet directory")
    shutil.rmtree(path)


def remove_plan_references(cfg, name):
    removed = {t["id"] for t in cfg.get("tunnels", []) if name in (t.get("entry"), t.get("exit"))}
    cfg["hosts"] = [n for n in cfg["hosts"] if n["id"] != name]
    if "tunnels" in cfg:
        cfg["tunnels"] = [t for t in cfg["tunnels"] if t["id"] not in removed]
    if "routes" in cfg:
        cfg["routes"] = [r for r in cfg["routes"] if r.get("node") != name and not any(c["instance"] in removed for c in r.get("candidates", []))]
    if "entry_groups" in cfg:
        cfg["entry_groups"] = [g for g in cfg["entry_groups"] if not any(
            m.get("node") == name or any(c["instance"] in removed for c in m.get("candidates", [])) for m in g.get("members", []))]


def managed_identity_metadata(path):
    private_directory(path.parent.parent)
    private_directory(path.parent)
    if path.is_symlink() or path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
        raise SSHFailure("identity", "preflight", "Saved managed identity storage is insecure.")
    return setup.load(path)


def cleanup_details(plan, cfg, api, name):
    pending = plan / ".onboarding" / name
    join = setup.load(pending / "join.json") if (pending / "join.json").is_file() else {}
    node = next((n for n in cfg["hosts"] if n["id"] == name), None)
    if node and not set(node["roles"]) <= {"agent", "probe"}:
        raise SSHFailure("cleanup_protected", "preflight", "The fleet Controller or load balancer cannot be removed through Agent cleanup.")
    alias = "wp-managed-" + hashlib.sha256(f"{cfg['cluster']}/{name}".encode()).hexdigest()[:24]
    directory = setup.MANAGED_SSH_DIR / alias
    identity_path = directory / "identity.json"
    identity = managed_identity_metadata(identity_path) if identity_path.is_file() else None
    selected = node or join.get("node")
    target = setup.ssh_target(selected["ssh"]) if selected else ""
    authorization = None
    state = "unknown"
    if identity:
        if identity.get("id") != name or (join and join["address"] != identity.get("tunnel_host")):
            raise SSHFailure("identity", "preflight", "Saved SSH identity does not match the unfinished enrollment.")
        matching_targets = ("", alias, f"{identity['user']}@{identity['host']}")
        if target not in matching_targets:
            raise SSHFailure("identity", "preflight", "Saved SSH identity and fleet target differ. Verify the original server before cleanup.")
        target = alias
        if (directory / "id_ed25519.pub").is_file():
            authorization = setup.managed_ssh_authorization(alias)
            setup.validate_managed_ssh_authorization(authorization)
        state_path = directory / "authorization-state.json"
        if state_path.is_file():
            state = setup.load(state_path).get("state", "unknown")
    profile = plan / name if node else pending / "profile"
    agent_path, probe_path = profile / "agent.json", profile / "probe-server.json"
    agent = setup.load(agent_path) if agent_path.is_file() else {}
    probe = setup.load(probe_path) if probe_path.is_file() else {}
    uninstall = bool(node or agent or probe)
    if not uninstall and any(n["id"] == name for n in api("/v1/nodes")):
        raise SSHFailure("cleanup_identity", "preflight", "No private Agent profile exists for this server. Verify its ownership and remove it from its original management host.")
    if uninstall and (not target or not (agent.get("token") or probe.get("token"))):
        raise SSHFailure("cleanup_identity", "preflight", "The server has no verified private deployment profile or SSH access.")
    # A failed password, fingerprint or key validation before any remote
    # mutation leaves only local identity files. Older records are uncertain
    # and must be checked using SSH before the local key is discarded.
    remove_key = bool(authorization and (uninstall or state != "not_registered"))
    if identity and not authorization and state != "not_registered":
        raise SSHFailure("cleanup_identity", "preflight", "The dedicated public key is missing. Restore it from its original private key before cleanup.")
    return {"id": name, "ssh": target, "alias": alias if identity else "", "authorization": authorization,
            "agent_digest": hashlib.sha256(agent.get("token", "").encode()).hexdigest(),
            "probe_digest": hashlib.sha256(probe.get("token", "").encode()).hexdigest(),
            "ca_digest": hashlib.sha256((plan / "ca/ca.crt").read_bytes()).hexdigest(),
            "uninstall": uninstall, "remove_key": remove_key, "uploads": join.get("uploads", []), "phase": "planned"}


def remote_cleanup(record, action, config):
    target = record["ssh"]
    flags = (*setup.ssh_flags(target), "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3")
    request = {key: record[key] for key in ("id", "authorization", "agent_digest", "probe_digest", "ca_digest")}
    request["uploads"] = record.get("uploads", [])
    request["action"] = action
    if action == "uninstall":
        archive = pathlib.Path(next(iter(config["archives"].values())))
        setup.archive_metadata(archive)
        with tarfile.open(archive, "r:gz") as package:
            member = package.getmember("wildpaqet-v4/scripts/uninstall-v4.sh")
            if not member.isfile() or member.size > 128 * 1024:
                raise ValueError("invalid verified uninstaller")
            request["uninstaller"] = base64.b64encode(package.extractfile(member).read()).decode()
    try:
        remote = setup.run("ssh", *flags, target, "mktemp -d /tmp/wild-v4-XXXXXXXX", capture=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise SSHFailure("network", "server_cleanup", "SSH timed out while preparing the remote cleanup directory.") from None
    except subprocess.CalledProcessError as error:
        raise ssh_failure("server_cleanup", error.stderr, error.returncode) from None
    if not re.fullmatch(r"/tmp/wild-v4-[A-Za-z0-9]{8}", remote):
        raise ValueError("unexpected remote cleanup directory")
    result = None
    try:
        with tempfile.TemporaryDirectory(dir=RUNTIME, prefix="cleanup-") as temporary:
            local = pathlib.Path(temporary) / "profile"
            local.mkdir(mode=0o700)
            (local / "cleanup.py").write_bytes(REMOTE_CLEANUP.read_bytes())
            setup.write(local / "request.json", request)
            try:
                setup.run("scp", *flags, "-r", str(local), target + ":" + remote + "/profile", timeout=60)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                setup.transfer_profile_chunks(local, target, flags, remote)
            # The uninstaller and request are verified before executing in the
            # authenticated SSH session. Remove the temporary directory in the
            # same session, even when the dedicated SSH key is removed.
            checks = " && ".join(f"printf '%s  %s\\n' {hashlib.sha256(file.read_bytes()).hexdigest()} {remote}/profile/{file.name} | sha256sum -c -" for file in sorted(local.iterdir()))
        command = f"python3 {remote}/profile/cleanup.py < {remote}/profile/request.json"
        invoke = f'if [ "$(id -u)" -eq 0 ]; then {command}; else sudo -n {command}; fi'
        execute = f"({checks}) && ({invoke}); status=$?; rm -rf -- {remote}; exit $status"
        result = ssh_command(["ssh", *flags, target, execute], "server_cleanup", 300, capture_stdout=True)
    finally:
        if result is None or result.returncode != 0:
            try:
                setup.run("ssh", *flags, target, f"rm -rf -- {remote}", timeout=20)
            except (subprocess.SubprocessError, OSError):
                pass
    messages = {
        61: ("cleanup_identity", "Remote WildControl installation belongs to a different fleet or cannot be identified."),
        62: ("cleanup_remote", "Remote V4 uninstaller did not confirm complete removal of services and files."),
        63: ("public_key_registration", "Could not safely remove the dedicated management key from authorized_keys."),
        64: ("privilege", "Server cleanup requires root or non-interactive sudo."),
    }
    if result.returncode in messages:
        category, message = messages[result.returncode]
        raise SSHFailure(category, "server_cleanup", message)
    if result.returncode != 0:
        reason = ssh_failure("server_cleanup", result.stderr, result.returncode)
        if reason.category == "public_key":
            raise SSHFailure("public_key", "server_cleanup", "Management key login failed. Retry cleanup with the original verified SSH credentials.")
        raise reason
    if "WILDCONTROL_CLEANUP_CONFIRMED" not in result.stdout.splitlines():
        raise SSHFailure("cleanup_remote", "server_cleanup", "SSH completed without confirming remote cleanup.")


def remove_management_link(name):
    unit = pathlib.Path("/etc/systemd/system") / ("wildcontrol-management-link-" + name + ".service")
    if unit.exists() or unit.is_symlink():
        if unit.is_symlink() or unit.stat().st_uid != 0 or \
                f"Description=WildControl management link to {name}\n" not in unit.read_text():
            raise ValueError("unexpected management link")
        setup.run("systemctl", "disable", "--now", unit.name)
        unit.unlink()
        setup.run("systemctl", "daemon-reload")


def verify_replaced_enrollment(plan, cfg, api, record, config):
    """Recover an abandoned profile when its original SSH target is now an active leaf."""
    name = record["id"]
    # This recovery has no remote artifacts of its own to remove. An old
    # dedicated SSH identity or recorded upload must still be cleaned normally.
    if record["alias"] or record["authorization"] or record["remove_key"] or record.get("uploads"):
        return False
    if any(node["id"] == name for node in cfg["hosts"]):
        return False
    nodes = api("/v1/nodes")
    if any(node["id"] == name for node in nodes):
        return False
    online = {node["id"] for node in nodes if node.get("online")}
    matches = [node for node in cfg["hosts"] if node["id"] in online and
               set(node["roles"]) <= {"agent", "probe"} and setup.ssh_target(node["ssh"]) == record["ssh"]]
    if len(matches) != 1:
        return False
    owner = cleanup_details(plan, cfg, api, matches[0]["id"])
    # Verify the current installation using the active node's private profile
    # over exactly the SSH target of the abandoned record.
    owner["ssh"] = record["ssh"]
    remote_cleanup(owner, "verify", config)
    return True


def remove_server(data, report=lambda failure: None):
    config = setup.load(CONFIG)
    plan = pathlib.Path(config["plan"])
    name = setup.identity(data["id"])
    try:
        with setup.fleet_lock(plan):
            cfg, api = setup.api_client(plan)
            pending = plan / ".onboarding"
            directory = pending / ".deletions"
            private_directory(directory)
            journal = directory / (name + ".json")
            if journal.is_symlink():
                raise ValueError("unexpected cleanup record")
            record = setup.load(journal) if journal.is_file() else cleanup_details(plan, cfg, api, name)
            if record.get("id") != name or record.get("phase") not in ("planned", "reserved", "remote_uninstalled", "remote_cleaned", "local_cleaned"):
                raise ValueError("invalid cleanup record")
            setup.write(journal, record)
            def advance(phase):
                record["phase"] = phase
                setup.write(journal, record)
            if data.get("auth") and record["phase"] in ("planned", "reserved", "remote_uninstalled") and record["ssh"]:
                # Use the original pinned managed identity only. Re-authorizing
                # it enables cleanup of a partially registered or removed key.
                expected = "wp-managed-" + hashlib.sha256(f"{cfg['cluster']}/{name}".encode()).hexdigest()[:24]
                expected_target = record["alias"] or f"{data['user']}@{data['host']}"
                if record["ssh"] != expected_target:
                    raise SSHFailure("identity", "preflight", "Cleanup credentials must match the original managed SSH identity.")
                alias = bootstrap(data, cfg["cluster"], config["archives"])
                if alias != expected or (record["alias"] and alias != record["alias"]):
                    raise SSHFailure("identity", "preflight", "Cleanup credentials identify a different server.")
                record["alias"] = record["ssh"] = alias
                record["authorization"] = setup.managed_ssh_authorization(alias)
                record["remove_key"] = True
                setup.write(journal, record)
            if record["phase"] == "planned":
                if record["uninstall"] or record.get("uploads"):
                    try:
                        remote_cleanup(record, "inspect", config)
                    except SSHFailure as failure:
                        if failure.category != "cleanup_identity" or not verify_replaced_enrollment(plan, cfg, api, record, config):
                            raise
                        record["uninstall"] = False
                elif record["remove_key"]:
                    remote_cleanup(record, "check_key", config)
                api(f"/v1/nodes/{name}/cleanup/begin", {})
                advance("reserved")
            if record["phase"] == "reserved":
                if record["uninstall"] or record.get("uploads"):
                    remote_cleanup(record, "uninstall", config)
                advance("remote_uninstalled")
            if record["phase"] == "remote_uninstalled":
                remove_management_link(name)
                if record["remove_key"]:
                    remote_cleanup(record, "key", config)
                advance("remote_cleaned")
            if record["phase"] == "remote_cleaned":
                remove_plan_references(cfg, name)
                inventory = plan / "inventory.json"
                if inventory.is_file():
                    source = setup.load(inventory)
                    remove_plan_references(source, name)
                    setup.write(inventory, source)
                    cfg["inventory_hash"] = hashlib.sha256(json.dumps(source, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                setup.write(plan / "fleet.json", cfg)
                protected_tree(plan / name)
                protected_tree(pending / name)
                if record["alias"]:
                    protected_tree(setup.MANAGED_SSH_DIR / record["alias"])
                advance("local_cleaned")
            api(f"/v1/nodes/{name}/cleanup/finish", {})
            journal.unlink()
        return 0
    except SSHFailure as failure:
        report(failure)
    except urllib.error.HTTPError as error:
        if error.code == 409:
            reason = error.read(1024).decode("utf-8", errors="replace").strip()
            known_reasons = {
                "wait for a fresh server report before deleting it",
                "delete all managed instances and listeners on this server first",
                "delete the server's paired tunnels first",
                "delete the server's entry group first",
                "delete the server's services first",
                "delete the server's service candidates first",
                "wait for pending operations and delete dependent resources first",
                "no pending server cleanup",
            }
            message = reason.capitalize() + "." if reason in known_reasons else "Remove the server's tunnels, services, listeners and pending operations before cleanup."
            report(SSHFailure("cleanup_dependency", "server_cleanup", message))
        else:
            report(SSHFailure("cleanup_controller", "server_cleanup", f"Controller rejected cleanup (HTTP {error.code}). Retry the same server cleanup."))
    except Exception:
        report(SSHFailure("cleanup_local", "server_cleanup", "Server cleanup could not finish. The private cleanup record is preserved for retry."))
    return 5


def reconnect_server(name):
    plan = pathlib.Path(setup.load(CONFIG)["plan"])
    with setup.fleet_lock(plan):
        cfg, api = setup.api_client(plan)
        node = next((host for host in cfg["hosts"] if host["id"] == name and "agent" in host["roles"]), None)
        if not node:
            raise SSHFailure("identity", "reconnect", "This Agent is not in the original private fleet.")
        if (plan / ".onboarding" / ".deletions" / (name + ".json")).exists():
            raise SSHFailure("cleanup_pending", "reconnect", "Finish server cleanup before recovering its Agent.")

        def observed():
            return next((item for item in api("/v1/nodes") if item["id"] == name), None)

        before = observed()
        if before is None:
            raise SSHFailure("identity", "reconnect", "This server has no current Controller enrollment.")
        if before.get("online"):
            return
        target = setup.ssh_target(node["ssh"])
        unit = SYSTEMD_UNITS / ("wildcontrol-management-link-" + name + ".service")
        since = str(int(time.time()))
        if unit.exists() or unit.is_symlink():
            info = unit.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or
                    f"Description=WildControl management link to {name}\n" not in unit.read_text()):
                raise SSHFailure("identity", "reconnect", "The saved management link does not match this Agent.")
            setup.run("systemctl", "restart", unit.name, timeout=20)
        else:
            # Starting an already-running Agent leaves its routes and engines alone.
            command = 'if [ "$(id -u)" -eq 0 ]; then systemctl start wildcontrol-agent.service; else sudo -n systemctl start wildcontrol-agent.service; fi'
            result = ssh_command(["ssh", *setup.ssh_flags(target), target, command], "agent_start", 25)
            if result.returncode != 0:
                raise ssh_failure("agent_start", result.stderr, result.returncode)
        for _ in range(12):
            current = observed()
            if current and current.get("online") and current.get("last_seen") != before.get("last_seen"):
                return
            time.sleep(3)
        if unit.is_file():
            logs = subprocess.run(["journalctl", "-u", unit.name, "--since", "@" + since, "-n", "30", "--no-pager", "-o", "cat"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace", timeout=5)
            failure = ssh_failure("management_link", logs.stdout, 255)
            if failure.category == "ssh_forwarding":
                raise SSHFailure("ssh_forwarding", "management_link", "SSH could not bind the remote management listener. Check its owner or forwarding policy on the Agent.")
            if failure.category in ("fingerprint", "public_key", "private_key", "network", "ssh_protocol"):
                raise failure
        raise SSHFailure("heartbeat", "reconnect", "The Agent did not send a fresh report. Check its Controller connection and trust settings.")


class Service:
    def __init__(self):
        self.jobs = []
        self.lock = threading.Lock()

    def reconnect_worker(self, job):
        try:
            reconnect_server(job["id"])
            result = {"state": "succeeded", "result": "Agent is reporting to the Controller."}
        except SSHFailure as failure:
            result = {"state": "failed", **failure.diagnostic()}
        except Exception:
            result = {"state": "failed", "category": "reconnect", "result": "Could not check the original fleet or start the saved management connection."}
        with self.lock:
            job.update(result)

    def worker(self, data, job):
        process = None
        result = 5
        error = ""
        diagnostic = {}
        removing = data.get("action") == "remove"
        try:
            # Use a private result file for classified messages only. The child
            # and its remote commands keep ordinary stdout/stderr discarded.
            with tempfile.TemporaryDirectory(dir=RUNTIME, prefix="result-") as tmp:
                result_file = pathlib.Path(tmp) / "diagnostic.json"
                process = subprocess.Popen([sys.executable, "-I", "-B", __file__, "--remove" if removing else "--install", str(result_file)],
                                           stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, start_new_session=True)
                with process.stdin:
                    process.stdin.write(json.dumps(data).encode())
                data.clear()
                result = process.wait(timeout=1200)
                if result != 0 and result_file.is_file():
                    diagnostic = setup.load(result_file)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            error = ("Server cleanup timed out. Retry removal; the private cleanup record is preserved." if removing else
                     "Installation timed out. Retry with the same server details.")
        except Exception:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            error = "Server cleanup worker unavailable." if removing else "Installer unavailable."
        finally:
            data.clear()
            with self.lock:
                job.update(diagnostic)
                job.update(state="succeeded" if result == 0 else "failed",
                           result=("Server, dedicated management key and private fleet records removed." if removing else
                                   "Management public key registered and verified with non-interactive SSH. Agent installation verified.")
                           if result == 0 else error or diagnostic.get("result") or RESULTS.get(result, RESULTS[5]))
                if removing and result == 0:
                    self.jobs = [other for other in self.jobs if other is job or other["id"] != job["id"]]

    def pending_jobs(self):
        """Expose recoverable local records even after the installer restarts."""
        try:
            plan = pathlib.Path(setup.load(CONFIG)["plan"])
            cfg = setup.load(plan / "fleet.json")
            installed = {n["id"] for n in cfg["hosts"]}
            jobs = {job["id"]: dict(job) for job in reversed(self.jobs)}
            pending = plan / ".onboarding"
            for path in pending.glob("*/join.json"):
                name = setup.identity(path.parent.name)
                if name not in installed and name not in jobs:
                    jobs[name] = {"id": name, "state": "unfinished", "result": "Unfinished enrollment can be retried or removed."}
            for path in setup.MANAGED_SSH_DIR.glob("*/identity.json"):
                try:
                    details = managed_identity_metadata(path)
                    name = setup.identity(details["id"])
                except (OSError, ValueError, KeyError):
                    continue
                if name not in installed and name not in jobs:
                    jobs[name] = {"id": name, "state": "unfinished", "result": "Unfinished managed SSH registration."}
                if name in jobs and name not in installed and jobs[name].get("action") not in ("remove", "reconnect"):
                    jobs[name]["connection"] = {key: details[key] for key in ("host", "port", "user", "tunnel_host", "fingerprint") if key in details}
            for path in (pending / ".deletions").glob("*.json"):
                name = setup.identity(path.stem)
                if name not in jobs or jobs[name].get("action") != "remove":
                    jobs[name] = {"id": name, "action": "remove", "state": "cleanup_pending", "result": "Server cleanup incomplete. Retry removal."}
            for name, job in jobs.items():
                if name in installed:
                    job["registered"] = True
            return list(jobs.values())
        except Exception:
            return [dict(job) for job in self.jobs]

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
                if any(j["state"] in ("installing", "removing", "reconnecting") for j in self.jobs):
                    return 409, "An installation is already in progress."
                try:
                    return 202, fleet_update.launch(request.get("tag", ""))
                except Exception:
                    return 400, "Update could not start. Check the release and ensure no fleet operation is active."
        if action == "status":
            with self.lock:
                return 200, {"available": True, "jobs": self.pending_jobs()}
        if action == "host_key":
            try:
                keys = scan_host_keys(*connection_fields(request))
            except SSHFailure as failure:
                return 400, str(failure)
            except (ValueError, OSError, subprocess.SubprocessError):
                return 400, "Invalid SSH endpoint or local SSH client unavailable."
            return 200, {"keys": [{"algorithm": key[0], "fingerprint": fp} for fp, key in keys.items()]}
        if action not in ("install", "remove", "reconnect"):
            return 400, "Invalid installer action."
        try:
            if action == "reconnect" or (action == "remove" and not request.get("auth")):
                name = setup.identity(request.get("id"))
            else:
                name = installation_fields(request)[0]
        except ValueError:
            return 400, "Invalid installation details."
        with self.lock:
            if fleet_update.status()["state"] in fleet_update.ACTIVE:
                return 409, "A fleet update is already in progress."
            if any(j["state"] in ("installing", "removing", "reconnecting") for j in self.jobs):
                return 409, "A server operation is already in progress."
            state = {"install": "installing", "remove": "removing", "reconnect": "reconnecting"}[action]
            job = {"id": name, "action": action, "state": state, "result": "", "started": int(time.time())}
            self.jobs = [job, *self.jobs[:31]]
            if action == "reconnect":
                threading.Thread(target=self.reconnect_worker, args=(job,), daemon=True).start()
            else:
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
    if len(sys.argv) == 3 and sys.argv[1] in ("--install", "--remove"):
        try:
            setup.CAPTURE_SSH_ERRORS = True
            def report(failure):
                setup.write(pathlib.Path(sys.argv[2]), failure.diagnostic())
            operation = remove_server if sys.argv[1] == "--remove" else install
            sys.exit(operation(json.load(sys.stdin), report))
        except Exception:
            sys.exit(2)
    Service().serve()
