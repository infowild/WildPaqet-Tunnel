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
import stat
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
ASKPASS = pathlib.Path(__file__).resolve().with_name("ssh-askpass.sh")
SOCKET = RUNTIME / "socket"
MAX_REQUEST = 128 * 1024
KEY_TYPES = {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


class SSHFailure(ValueError):
    """A bounded diagnostic safe to return to the panel, including on retries."""

    def __init__(self, category, phase, message):
        super().__init__(message)
        self.category = category
        self.phase = phase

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
    network_errors = (
        (("could not resolve hostname", "getaddrinfo", "name or service not known", "temporary failure in name resolution"), "DNS resolution failed."),
        (("connection refused",), "TCP connection refused by the SSH endpoint."),
        (("connection timed out", "operation timed out", "connection timeout", "timed out during banner exchange"), "SSH connection timed out."),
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
            return SSHFailure("network", phase, message)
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
        raise SSHFailure("network", phase, "SSH operation timed out.") from None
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
    if not key.exists():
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
    # BatchMode SSH session. The same gate is used for new and resumed installs.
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
    existing = ssh_command(verification, "key_verification", 20, input=public_key, capture_stdout=True)
    if existing.returncode == 0:
        confirm_key_command(existing, "key_verification", verified_marker)
        return alias
    failure = bootstrap_failure(existing, "key_verification")
    if existing.returncode != 43 and failure.category != "public_key":
        raise failure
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
        registered = ssh_command([*args, address, command], "key_registration", 35,
                                 input=public_key, env=env, capture_stdout=True)
        confirm_key_command(registered, "key_registration", registered_marker, data["auth"])
    finally:
        os.close(secret)
        if private is not None:
            os.close(private)
    verified = ssh_command(verification, "key_verification", 20, input=public_key, capture_stdout=True)
    confirm_key_command(verified, "key_verification", verified_marker)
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
        except subprocess.CalledProcessError as error:
            command = pathlib.Path(error.cmd[0]).name
            if command in ("ssh", "scp"):
                phase = "management_link" if "-R" in error.cmd else "file_transfer" if command == "scp" else "agent_deployment"
                report(ssh_failure(phase, error.stderr, error.returncode))
            return 5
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
        diagnostic = {}
        try:
            # Use a private result file for classified messages only. The child
            # and its remote commands keep ordinary stdout/stderr discarded.
            with tempfile.TemporaryDirectory(dir=RUNTIME, prefix="result-") as tmp:
                result_file = pathlib.Path(tmp) / "diagnostic.json"
                process = subprocess.Popen([sys.executable, "-I", "-B", __file__, "--install", str(result_file)],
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
            error = "Installation timed out. Retry with the same server details."
        except Exception:
            if process is not None and process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            error = "Installer unavailable."
        finally:
            data.clear()
            with self.lock:
                job.update(diagnostic)
                job.update(state="succeeded" if result == 0 else "failed",
                           result="Management public key registered and verified with non-interactive SSH. Agent installation verified."
                           if result == 0 else error or diagnostic.get("result") or RESULTS.get(result, RESULTS[5]))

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
            except SSHFailure as failure:
                return 400, str(failure)
            except (ValueError, OSError, subprocess.SubprocessError):
                return 400, "Invalid SSH endpoint or local SSH client unavailable."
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
    if len(sys.argv) == 3 and sys.argv[1] == "--install":
        try:
            setup.CAPTURE_SSH_ERRORS = True
            def report(failure):
                setup.write(pathlib.Path(sys.argv[2]), failure.diagnostic())
            sys.exit(install(json.load(sys.stdin), report))
        except Exception:
            sys.exit(2)
    Service().serve()
