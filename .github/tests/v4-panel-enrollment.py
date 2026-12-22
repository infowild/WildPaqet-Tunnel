#!/usr/bin/env python3
"""Security and SSH authentication regression tests for panel installation."""

import importlib.util
import json
import multiprocessing
import os
import pathlib
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("enrollment", ROOT / "scripts/enrollment_service.py")
enrollment = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(enrollment)


def request(**changes):
    data = dict(id="test-node", host="127.0.0.1", tunnel_host="127.0.0.1", port=22222,
                user="root", auth="password", password="sample-password",
                fingerprint="SHA256:" + "a" * 43)
    data.update(changes)
    return data


class EnrollmentSecurity(unittest.TestCase):
    def test_validation(self):
        enrollment.installation_fields(request())
        for fields in ({"host": "-oProxyCommand=bad"}, {"port": True}, {"port": 0},
                       {"user": "root\nProxyCommand"}, {"id": "../escape"},
                       {"fingerprint": ""}, {"password": "x\ny"},
                       {"private_key": "mixed credential"}, {"password": ""}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                enrollment.installation_fields(request(**fields))

    def test_fingerprint_mismatch_stops_before_authentication(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(enrollment.setup, "MANAGED_SSH_DIR", pathlib.Path(tmp) / "ssh"), \
                    patch.object(enrollment, "scan_host_keys", return_value={"SHA256:" + "b" * 43: ("ssh-ed25519", "key")}), \
                    patch.object(enrollment.subprocess, "run") as process:
                # The production helper runs as root; avoid weakening the real storage check.
                with patch.object(enrollment, "private_directory", side_effect=lambda p: p.mkdir(parents=True, exist_ok=True)):
                    with self.assertRaisesRegex(ValueError, "does not match"):
                        enrollment.bootstrap(request(), "cluster")
                process.assert_not_called()
                self.assertFalse(any((pathlib.Path(tmp) / "ssh").glob("*/id_ed25519")))

    def test_secret_anonymous_file(self):
        secret = "sample-password"
        fd, path = enrollment.secret_fd(secret)
        try:
            self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o600)
            self.assertEqual(pathlib.Path(path).read_text(), secret)
        finally:
            os.close(fd)
        self.assertFalse(pathlib.Path(path).exists())

    def test_public_job_status(self):
        service = enrollment.Service()
        service.jobs.append({"id": "test", "state": "installing", "result": ""})
        status, data = service.dispatch({"action": "status", "password": "sample-password"})
        self.assertEqual(status, 200)
        self.assertNotIn("sample-password", json.dumps(data))
        status, _ = service.dispatch(dict(request(), action="install"))
        self.assertEqual(status, 409)

    def test_socket_peer_identity(self):
        context = multiprocessing.get_context("fork")
        for uid, expected in ((os.getuid(), True), (os.getuid() + 1, False)):
            with tempfile.TemporaryDirectory() as tmp:
                address = pathlib.Path(tmp) / "socket"
                with patch.object(enrollment, "SOCKET", address), \
                        patch.object(enrollment.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=uid)):
                    process = context.Process(target=enrollment.Service().serve)
                    process.start()
                    try:
                        for _ in range(100):
                            if address.exists():
                                break
                            time.sleep(0.01)
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                            conn.settimeout(2)
                            conn.connect(str(address))
                            try:
                                conn.sendall(b'{"action":"status"}\n')
                                reply = conn.recv(4096)
                            except (BrokenPipeError, ConnectionResetError):
                                reply = b""
                        if expected:
                            self.assertEqual(json.loads(reply)["status"], 200)
                        else:
                            self.assertEqual(reply, b"")
                    finally:
                        process.terminate()
                        process.join(5)

    def test_fleet_lock_serializes_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = pathlib.Path(tmp)
            with enrollment.setup.fleet_lock(plan):
                with self.assertRaisesRegex(RuntimeError, "in progress"):
                    with enrollment.setup.fleet_lock(plan):
                        self.fail("overlapping operation accepted")

    def test_installation_reuses_existing_enrollment_pipeline(self):
        for resumed in (False, True):
            with self.subTest(resumed=resumed), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                plan = root / "plan"
                plan.mkdir()
                config = root / "config.json"
                config.write_text(json.dumps({"plan": str(plan), "archives": {"linux/amd64": str(root / "bundle")}}))
                runtime = root / "run"
                runtime.mkdir()
                alias = "wp-managed-" + "a" * 24
                if resumed:
                    pending = plan / ".onboarding/test-node"
                    pending.mkdir(parents=True)
                    (pending / "join.json").write_text(json.dumps({"node": {"ssh": alias}, "address": "127.0.0.1"}))
                requests = []
                def api(path, payload=None):
                    requests.append((path, payload))
                    return [{"id": "test-node"}] if resumed and path == "/v1/nodes" else [] if path == "/v1/nodes" else {"code": "ticket"}
                data = request()
                with patch.object(enrollment, "CONFIG", config), patch.object(enrollment, "RUNTIME", runtime), \
                        patch.object(enrollment.setup, "api_client", return_value=({"cluster": "test", "hosts": []}, api)), \
                        patch.object(enrollment, "bootstrap", return_value=alias), \
                        patch.object(enrollment.setup, "ssh_architectures", return_value={"test-node": "linux/amd64"}), \
                        patch.object(enrollment.setup, "archive_metadata", return_value=("linux/amd64", "digest")), \
                        patch.object(enrollment.setup, "enrollment_prepare") as prepare, \
                        patch.object(enrollment.setup, "enrollment_deploy") as deploy:
                    self.assertEqual(enrollment.install(data), 0)
                    self.assertEqual(prepare.call_args.kwargs["code"], "test-node" if resumed else "ticket")
                    deploy.assert_called_once()
                self.assertNotIn("password", data)
                self.assertNotIn("sample-password", json.dumps(requests))
                self.assertEqual(any(path == "/v1/onboarding" for path, _ in requests), not resumed)


def ssh_lab(sshd):
    """Run only inside a dedicated mount and network namespace."""
    for kind in ("mnt", "net"):
        if os.readlink(f"/proc/self/ns/{kind}") == os.readlink(f"/proc/1/ns/{kind}"):
            raise RuntimeError("SSH lab requires isolated mount and network namespaces")
    root = pathlib.Path(tempfile.mkdtemp(prefix="wild-enroll-ssh-"))
    password = secrets.token_hex(18)
    passphrase = secrets.token_hex(18)
    def run(*args, **kwargs):
        return subprocess.run(list(map(str, args)), check=True, **kwargs)

    try:
        run("ip", "link", "set", "lo", "up")
        # A fresh root home and password exist only in this mount namespace.
        home = root / "home"
        home.mkdir(mode=0o700)
        run("mount", "--bind", home, "/root")
        shadow = root / "shadow"
        hashed = run("openssl", "passwd", "-6", "-stdin", input=password + "\n",
                     text=True, capture_output=True).stdout.strip()
        entries = pathlib.Path("/etc/shadow").read_text().splitlines()
        shadow.write_text("\n".join("root:" + hashed + ":" + line.split(":", 2)[2] if line.startswith("root:") else line for line in entries) + "\n")
        shadow.chmod(0o600)
        run("mount", "--bind", shadow, "/etc/shadow")
        passwd = root / "passwd"
        passwd.write_text(pathlib.Path("/etc/passwd").read_text() + "\nsshd:x:987:65534:SSH sandbox:/run/sshd:/usr/sbin/nologin\n")
        run("mount", "--bind", passwd, "/etc/passwd")
        run("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/run")
        pathlib.Path("/run/sshd").mkdir()
        # New OpenSSH releases split the session process out of the server binary.
        run("mount", "--bind", sshd.parents[1] / "lib/openssh", "/usr/lib/openssh")
        host_key = root / "hostkey"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host_key)
        user_key = root / "provided"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", passphrase, "-f", user_key)
        authorized = pathlib.Path("/root/.ssh")
        authorized.mkdir(mode=0o700)
        (authorized / "authorized_keys").write_text(user_key.with_suffix(".pub").read_text())
        (authorized / "authorized_keys").chmod(0o600)
        cfg = root / "sshd_config"
        cfg.write_text(f"Port 22222\nListenAddress 127.0.0.1\nHostKey {host_key}\n"
                       f"PidFile {root / 'sshd.pid'}\nUsePAM no\nPermitRootLogin yes\n"
                       "PasswordAuthentication yes\nKbdInteractiveAuthentication no\n"
                       "AuthorizedKeysFile .ssh/authorized_keys\nStrictModes yes\n"
                       "PerSourcePenalties no\n")
        env = dict(os.environ, LD_LIBRARY_PATH=str(sshd.parents[1] / "lib/x86_64-linux-gnu"))
        server_log = root / "sshd.log"
        with server_log.open("wb") as log:
            server = subprocess.Popen([str(sshd), "-D", "-e", "-f", str(cfg)], env=env,
                                      stdout=subprocess.DEVNULL, stderr=log)
        try:
            for _ in range(20):
                if server.poll() is not None:
                    raise RuntimeError(server_log.read_text())
                try:
                    fingerprint = next(iter(enrollment.scan_host_keys("127.0.0.1", 22222)))
                    break
                except ValueError:
                    time.sleep(0.25)
            else:
                raise RuntimeError("test SSH listener unavailable")
            enrollment.RUNTIME = root / "runtime"
            enrollment.RUNTIME.mkdir(mode=0o700)
            enrollment.setup.MANAGED_SSH_DIR = root / "managed"
            original_keys = (authorized / "authorized_keys").read_text()
            try:
                enrollment.bootstrap(request(id="unsupported-arch", password=password, fingerprint=fingerprint),
                                     "test", ("linux/arm64",))
            except subprocess.CalledProcessError as error:
                assert error.returncode == 4
            else:
                raise AssertionError("unsupported target architecture was accepted")
            assert (authorized / "authorized_keys").read_text() == original_keys
            print("Unsupported architecture rejected before management key authorization PASS")
            for data in (
                request(id="wrong-fingerprint", password=password),
                request(id="wrong-password", fingerprint=fingerprint, password="invalid-password"),
            ):
                try:
                    enrollment.bootstrap(data, "test")
                except (ValueError, subprocess.CalledProcessError):
                    pass
                else:
                    raise AssertionError("incorrect SSH credentials were accepted")
            for data in (
                request(id="password-node", password=password, fingerprint=fingerprint),
                request(id="key-node", auth="key", password="", private_key=user_key.read_text(),
                        passphrase=passphrase, fingerprint=fingerprint),
            ):
                alias = enrollment.bootstrap(data, "test")
                run("ssh", *enrollment.setup.ssh_flags(alias), alias, "true")
                # Retrying with a bogus original password still works using the
                # already authorized, pinned management identity.
                retry = dict(data, auth="password", password="unused", private_key="", passphrase="")
                assert enrollment.bootstrap(retry, "test") == alias
                print(data["id"], "SSH authentication and dedicated key PASS")
            for path in enrollment.setup.MANAGED_SSH_DIR.rglob("*"):
                if path.is_file():
                    assert path.stat().st_mode & 0o077 == 0
                    content = path.read_text()
                    assert password not in content and passphrase not in content and user_key.read_text() not in content
            print("Wrong fingerprint, wrong password, non-default port, retry and private storage PASS")
        except Exception:
            print(server_log.read_text()[-4000:])
            raise
        finally:
            server.terminate()
            server.wait(timeout=10)
    finally:
        # The namespace is disposable. Its mounted files must be released before
        # removing this test directory.
        for mount in ("/usr/lib/openssh", "/run", "/etc/passwd", "/etc/shadow", "/root"):
            subprocess.run(["umount", mount], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import shutil
        shutil.rmtree(root)


def verify_bundle(archive):
    """Exercise the installer's actual verified-archive cache and unit setup."""
    if os.geteuid() != 0:
        raise RuntimeError("archive setup check requires root")
    archive = archive.resolve()
    setup = enrollment.setup
    architecture, digest = setup.archive_metadata(archive)
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        plan = root / "plan"
        etc = root / "etc"
        binaries = root / "bin"
        units = root / "units"
        for directory in (plan, plan / "ca", etc, binaries, units):
            directory.mkdir(mode=0o700)
        cfg = {"admin_token": "fixture-token"}
        setup.write(plan / "fleet.json", cfg)
        setup.write(etc / "controller.json", cfg)
        (plan / "ca/ca.key").touch(mode=0o600)
        paths = {
            "/var/lib/wildcontrol-enrollment": root / "state",
            "/etc/systemd/system/wildcontrol-enrollment.service": units / "wildcontrol-enrollment.service",
        }
        def mapped_path(value):
            return paths.get(str(value), pathlib.Path(value))
        normal_run = subprocess.run
        systemctl = []
        def checked_run(args, *extra, **kwargs):
            if args[0] == "systemctl":
                systemctl.append(tuple(args))
                return subprocess.CompletedProcess(args, 0)
            return normal_run(args, *extra, **kwargs)
        with patch.object(setup, "ETC", etc), patch.object(setup, "BIN", str(binaries)), \
                patch.object(setup, "pathlib", SimpleNamespace(Path=mapped_path, PurePosixPath=pathlib.PurePosixPath)), \
                patch.object(setup.subprocess, "run", side_effect=checked_run):
            with setup.fleet_lock(plan):
                setup.configure_panel_enrollment(plan, [archive])
        config = setup.load(etc / "enrollment-service.json")
        cached = pathlib.Path(config["archives"][architecture])
        assert setup.archive_metadata(cached) == (architecture, digest)
        for file in (cached, cached.with_name(cached.name + ".sha256"), etc / "enrollment-service.json",
                     binaries / "installer/setup-v4.py", binaries / "installer/enrollment_service.py",
                     binaries / "installer/fleet_update.py"):
            assert file.stat().st_mode & 0o077 == 0
        assert ("systemctl", "enable", "--now", "wildcontrol-enrollment.service") in systemctl
        assert (units / "wildcontrol-enrollment.service").stat().st_mode & 0o777 == 0o644
        print("Verified archive cache, installer files, root-private configuration and unit activation PASS")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--ssh-lab":
        ssh_lab(pathlib.Path(sys.argv[2]).resolve())
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-bundle":
        verify_bundle(pathlib.Path(sys.argv[2]))
    else:
        unittest.main()
