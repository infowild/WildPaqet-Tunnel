#!/usr/bin/env python3
"""Security and SSH authentication regression tests for panel installation."""

import importlib.util
import io
import json
import multiprocessing
import os
import pathlib
import shutil
import secrets
import socket
import stat
import subprocess
import sys
import tarfile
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
    def test_reconnect_uses_saved_identity_and_requires_fresh_heartbeat(self):
        cfg = {"hosts": [{"id": "test-node", "roles": ["agent"], "ssh": "saved-target"}]}
        offline = [{"id": "test-node", "online": False, "last_seen": "old"}]
        fresh = [{"id": "test-node", "online": True, "last_seen": "new"}]
        with tempfile.TemporaryDirectory() as tmp:
            api = unittest.mock.Mock(side_effect=[offline, offline, fresh])
            with patch.object(enrollment, "SYSTEMD_UNITS", pathlib.Path(tmp)), \
                 patch.object(enrollment.setup, "load", return_value={"plan": tmp}), \
                 patch.object(enrollment.setup, "fleet_lock"), \
                 patch.object(enrollment.setup, "api_client", return_value=(cfg, api)), \
                 patch.object(enrollment.setup, "ssh_target", return_value="saved-target"), \
                 patch.object(enrollment.setup, "ssh_flags", return_value=["-F", "saved-config"]), \
                 patch.object(enrollment, "ssh_command", return_value=SimpleNamespace(returncode=0)) as command, \
                 patch.object(enrollment.time, "sleep"):
                enrollment.reconnect_server("test-node")
                arguments, stage, _ = command.call_args.args
                self.assertEqual(arguments[:4], ["ssh", "-F", "saved-config", "saved-target"])
                self.assertIn("systemctl start wildcontrol-agent.service", arguments[-1])
                self.assertEqual(stage, "agent_start")
                self.assertEqual(api.call_count, 3)
                api.side_effect = [fresh]
                command.reset_mock()
                enrollment.reconnect_server("test-node")
                command.assert_not_called()
                api.side_effect = [offline] + [offline] * 12
                with self.assertRaises(enrollment.SSHFailure) as failure:
                    enrollment.reconnect_server("test-node")
                self.assertEqual(failure.exception.category, "heartbeat")

    def test_reconnect_reports_busy_forward_without_killing_ssh_sessions(self):
        cfg = {"hosts": [{"id": "test-node", "roles": ["agent"], "ssh": "saved-target"}]}
        offline = [{"id": "test-node", "online": False, "last_seen": "old"}]
        unit = unittest.mock.Mock(name="systemd unit")
        unit.name = "wildcontrol-management-link-test-node.service"
        unit.exists.return_value = unit.is_file.return_value = True
        unit.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
        unit.read_text.return_value = "Description=WildControl management link to test-node\n"
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(enrollment, "SYSTEMD_UNITS") as units, \
                 patch.object(enrollment.setup, "load", return_value={"plan": tmp}), \
                 patch.object(enrollment.setup, "fleet_lock"), \
                 patch.object(enrollment.setup, "api_client", return_value=(cfg, lambda _: offline)), \
                 patch.object(enrollment.setup, "run") as systemctl, \
                 patch.object(enrollment, "ssh_command") as ssh, \
                 patch.object(enrollment.time, "sleep"), \
                 patch.object(enrollment.subprocess, "run", return_value=SimpleNamespace(
                     stdout="Error: remote port forwarding failed for listen port 49152\n")) as journal:
                units.__truediv__.return_value = unit
                with self.assertRaises(enrollment.SSHFailure) as failure:
                    enrollment.reconnect_server("test-node")
                self.assertEqual(failure.exception.category, "ssh_forwarding")
                systemctl.assert_called_once_with("systemctl", "restart", unit.name, timeout=20)
                ssh.assert_not_called()
                self.assertEqual(journal.call_args.args[0][:3], ["journalctl", "-u", unit.name])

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

    def test_ssh_diagnostics_are_classified_and_safe(self):
        cases = (
            ("ssh: Could not resolve hostname example.invalid: Name or service not known", "key", "network"),
            ("ssh: connect to host example.net port 22: Connection refused", "key", "network"),
            ("ssh: connect to host example.net port 22: Connection timed out", "key", "network"),
            ("Host key verification failed.", "key", "fingerprint"),
            ("root@example.net: Permission denied (publickey,password).", "password", "password"),
            ("root@example.net: Permission denied (publickey).", "key", "public_key"),
            ("ssh_askpass: exec(/run/wildcontrol-enrollment/askpass): Permission denied\nroot@example.net: Permission denied (publickey,password).", "password", "ssh_askpass"),
            ('Load key "/proc/123/fd/4": incorrect passphrase supplied to decrypt private key', "key", "private_key"),
        )
        for stderr, auth, category in cases:
            with self.subTest(category=category):
                failure = enrollment.ssh_failure("key_registration", stderr + "\nsample-password", 255, auth)
                self.assertEqual(failure.category, category)
                self.assertNotIn("sample-password", json.dumps(failure.diagnostic()))
                self.assertNotIn("/proc/123/fd/4", json.dumps(failure.diagnostic()))
        failure = enrollment.ssh_failure("file_transfer", "Permission denied (publickey).\nscp: Connection closed", 1)
        self.assertEqual(failure.category, "public_key")
        failure = enrollment.ssh_failure("management_link", "Error: remote port forwarding failed for listen port 2222", 255)
        self.assertEqual(failure.category, "ssh_forwarding")

    def test_key_confirmation_requires_remote_acknowledgement(self):
        result = subprocess.CompletedProcess([], 0, "", "")
        with self.assertRaises(enrollment.SSHFailure) as failure:
            enrollment.confirm_key_command(result, "key_verification", "WILDCONTROL_KEY_VERIFIED")
        self.assertEqual(failure.exception.category, "public_key_registration")

    def test_key_verification_retries_only_timeouts(self):
        args = ["ssh", "wp-managed-test"]
        marker = "WILDCONTROL_KEY_VERIFIED"
        success = subprocess.CompletedProcess(args, 0, marker + "\n", "")
        timeout = subprocess.CompletedProcess(args, 255, "", "Connection timed out during banner exchange")
        process_timeout = subprocess.TimeoutExpired(args, 20)
        rejected = subprocess.CompletedProcess(args, 255, "", "Permission denied (publickey).")
        missing = subprocess.CompletedProcess(args, 43, "", "")
        with patch.object(enrollment.time, "sleep"), patch.object(enrollment.subprocess, "run") as run:
            run.side_effect = [timeout, success]
            self.assertTrue(enrollment.verify_management_key(args, "key\n", marker))
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[0], run.call_args_list[1])
            run.reset_mock()
            run.side_effect = [process_timeout, timeout]
            with self.assertRaisesRegex(enrollment.SSHFailure, "timed out twice"):
                enrollment.verify_management_key(args, "key\n", marker, allow_unregistered=True)
            self.assertEqual(run.call_count, 2)
            for result in (rejected, missing):
                run.reset_mock()
                run.side_effect = [result, result]
                self.assertFalse(enrollment.verify_management_key(args, "key\n", marker, allow_unregistered=True))
                with self.assertRaises(enrollment.SSHFailure):
                    enrollment.verify_management_key(args, "key\n", marker)
                self.assertEqual(run.call_count, 2)
            for returncode, error, category in (
                (255, "Host key verification failed.", "fingerprint"),
                (255, "Connection refused", "network"),
                (1, "Connection timed out", "network"),
            ):
                with self.subTest(error=error, returncode=returncode):
                    run.reset_mock()
                    run.side_effect = [subprocess.CompletedProcess(args, returncode, "", error), success]
                    with self.assertRaises(enrollment.SSHFailure) as failure:
                        enrollment.verify_management_key(args, "key\n", marker, allow_unregistered=True)
                    self.assertEqual(failure.exception.category, category)
                    run.assert_called_once()

    def test_worker_reports_classified_failure(self):
        service = enrollment.Service()
        job = {"id": "test", "state": "installing", "result": ""}
        failure = enrollment.SSHFailure("password", "key_registration", "SSH password authentication rejected.")
        data = request()
        popen = subprocess.Popen
        def child(args, **kwargs):
            code = "import json, pathlib, sys; json.load(sys.stdin); pathlib.Path(sys.argv[1]).write_text(sys.argv[2]); sys.exit(3)"
            return popen([sys.executable, "-c", code, args[-1], json.dumps(failure.diagnostic())], **kwargs)
        with tempfile.TemporaryDirectory() as tmp, patch.object(enrollment, "RUNTIME", pathlib.Path(tmp)), \
                patch.object(enrollment.subprocess, "Popen", side_effect=child):
            service.worker(data, job)
        self.assertEqual(job["state"], "failed")
        self.assertEqual(job["category"], "password")
        self.assertEqual(job["phase"], "key_registration")
        self.assertEqual(job["result"], failure.diagnostic()["result"])
        self.assertEqual(data, {})
        self.assertNotIn("sample-password", json.dumps(job))

    def test_failed_key_verification_stops_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            config = root / "config.json"
            config.write_text(json.dumps({"plan": str(root), "archives": {"linux/amd64": str(root / "bundle")}}))
            failure = enrollment.SSHFailure("public_key", "key_verification", "Management key rejected.")
            report = []
            data = request()
            with patch.object(enrollment, "CONFIG", config), \
                    patch.object(enrollment.setup, "api_client", return_value=({"cluster": "test", "hosts": []}, lambda *args: [])), \
                    patch.object(enrollment.setup, "archive_metadata", return_value=("linux/amd64", "digest")), \
                    patch.object(enrollment, "bootstrap", side_effect=failure), \
                    patch.object(enrollment.setup, "ssh_architectures") as architecture, \
                    patch.object(enrollment.setup, "enrollment_prepare") as prepare, \
                    patch.object(enrollment.setup, "enrollment_deploy") as deploy:
                self.assertEqual(enrollment.install(data, report.append), 3)
                architecture.assert_not_called()
                prepare.assert_not_called()
                deploy.assert_not_called()
            self.assertEqual(report, [failure])
            self.assertNotIn("password", data)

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
        for resumed in (False, True, "manual"):
            with self.subTest(resumed=resumed), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                plan = root / "plan"
                plan.mkdir()
                config = root / "config.json"
                config.write_text(json.dumps({"plan": str(plan), "archives": {"linux/amd64": str(root / "bundle")}}))
                runtime = root / "run"
                runtime.mkdir()
                alias = "wp-managed-" + enrollment.hashlib.sha256(b"test/test-node").hexdigest()[:24]
                if resumed:
                    pending = plan / ".onboarding/test-node"
                    pending.mkdir(parents=True)
                    (pending / "join.json").write_text(json.dumps({"node": {"ssh": "root@127.0.0.1" if resumed == "manual" else alias}, "address": "127.0.0.1"}))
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
                    if resumed:
                        self.assertEqual(enrollment.setup.load(pending / "join.json")["node"]["ssh"], alias)
                self.assertNotIn("password", data)
                self.assertNotIn("sample-password", json.dumps(requests))
                self.assertEqual(any(path == "/v1/onboarding" for path, _ in requests), not resumed)

    def test_cleanup_unfinished_registration_without_remote_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, name = pathlib.Path(tmp), "test-node"
            plan, managed = root / "plan", root / "managed"
            (plan / "ca").mkdir(parents=True)
            (plan / "ca/ca.crt").write_text("test-ca")
            alias = "wp-managed-" + enrollment.hashlib.sha256(f"test/{name}".encode()).hexdigest()[:24]
            identity = managed / alias
            identity.mkdir(parents=True)
            enrollment.setup.write(identity / "identity.json", dict(id=name, user="root", host="127.0.0.1", tunnel_host="127.0.0.1"))
            enrollment.setup.write(identity / "authorization-state.json", {"state": "not_registered"})
            config = root / "config.json"
            enrollment.setup.write(config, {"plan": str(plan), "archives": {}})
            enrollment.setup.write(plan / "fleet.json", {"cluster": "test", "hosts": []})
            calls = []
            def api(path, payload=None):
                calls.append(path)
                return [] if path == "/v1/nodes" else {}
            def private_directory(path):
                path.mkdir(parents=True, exist_ok=True)
            def remove_tree(path):
                if path.exists():
                    shutil.rmtree(path)
            with patch.object(enrollment, "CONFIG", config), patch.object(enrollment.setup, "MANAGED_SSH_DIR", managed), \
                    patch.object(enrollment.setup, "api_client", return_value=(enrollment.setup.load(plan / "fleet.json"), api)), \
                    patch.object(enrollment, "private_directory", side_effect=private_directory), \
                    patch.object(enrollment, "managed_identity_metadata", side_effect=enrollment.setup.load), \
                    patch.object(enrollment, "protected_tree", side_effect=remove_tree), \
                    patch.object(enrollment, "remote_cleanup") as remote, patch.object(enrollment, "remove_management_link"):
                self.assertEqual(enrollment.remove_server({"id": name}), 0)
                remote.assert_not_called()
            self.assertFalse(identity.exists())
            self.assertEqual(calls[-2:], [f"/v1/nodes/{name}/cleanup/begin", f"/v1/nodes/{name}/cleanup/finish"])

    def test_cleanup_retry_retains_private_profile_until_remote_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, name = pathlib.Path(tmp), "test-node"
            plan = root / "plan"
            (plan / "ca").mkdir(parents=True)
            (plan / "ca/ca.crt").write_text("test-ca")
            profile = plan / name
            profile.mkdir()
            enrollment.setup.write(profile / "agent.json", {"id": name, "token": "test-token"})
            enrollment.setup.write(profile / "probe-server.json", {"token": "probe-token"})
            config = root / "config.json"
            host = {"id": name, "ssh": "root@127.0.0.1", "roles": ["agent", "probe"]}
            fleet = {"cluster": "test", "hosts": [host]}
            enrollment.setup.write(plan / "fleet.json", fleet)
            enrollment.setup.write(config, {"plan": str(plan), "archives": {}})
            calls, actions = [], []
            def api(path, payload=None):
                calls.append(path)
                return {}
            def remove_tree(path):
                if path.exists():
                    shutil.rmtree(path)
            def remote(record, action, config):
                actions.append(action)
                if action == "uninstall" and actions.count("uninstall") == 1:
                    raise enrollment.SSHFailure("network", "server_cleanup", "Connection lost")
            journal = plan / ".onboarding/.deletions" / (name + ".json")
            with patch.object(enrollment, "CONFIG", config), \
                    patch.object(enrollment.setup, "MANAGED_SSH_DIR", root / "managed"), \
                    patch.object(enrollment.setup, "api_client", side_effect=lambda p: (enrollment.setup.load(p / "fleet.json"), api)), \
                    patch.object(enrollment, "private_directory", side_effect=lambda p: p.mkdir(parents=True, exist_ok=True)), \
                    patch.object(enrollment, "protected_tree", side_effect=remove_tree), \
                    patch.object(enrollment, "remote_cleanup", side_effect=remote), patch.object(enrollment, "remove_management_link"):
                messages = []
                self.assertEqual(enrollment.remove_server({"id": name}, messages.append), 5)
                self.assertEqual(messages[0].category, "network")
                self.assertEqual(enrollment.setup.load(journal)["phase"], "reserved")
                self.assertTrue(profile.is_dir())
                self.assertEqual(enrollment.setup.load(plan / "fleet.json")["hosts"], [host])
                self.assertEqual(enrollment.remove_server({"id": name}), 0)
            self.assertFalse(profile.exists())
            self.assertFalse(journal.exists())
            self.assertEqual(enrollment.setup.load(plan / "fleet.json")["hosts"], [])
            self.assertEqual(actions, ["inspect", "uninstall", "uninstall"])
            self.assertEqual(calls, [f"/v1/nodes/{name}/cleanup/begin", f"/v1/nodes/{name}/cleanup/finish"])

    def test_cleanup_abandoned_profile_at_active_node_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            plan = root / "plan"
            (plan / "ca").mkdir(parents=True)
            (plan / "ca/ca.crt").write_text("test-ca")
            host = {"id": "active", "ssh": "root@127.0.0.1", "roles": ["agent", "probe"]}
            fleet = {"cluster": "test", "hosts": [host]}
            profile = plan / "active"
            profile.mkdir()
            enrollment.setup.write(profile / "agent.json", {"id": "active", "token": "active-token"})
            pending = plan / ".onboarding/old"
            (pending / "profile").mkdir(parents=True)
            enrollment.setup.write(pending / "join.json", {"node": dict(host, id="old"), "address": "127.0.0.1"})
            enrollment.setup.write(pending / "profile/agent.json", {"id": "old", "token": "old-token"})
            config = root / "config.json"
            enrollment.setup.write(config, {"plan": str(plan), "archives": {}})
            enrollment.setup.write(plan / "fleet.json", fleet)
            actions = []
            def api(path, payload=None):
                return [{"id": "active", "online": True}] if path == "/v1/nodes" else {}
            def remove_tree(path):
                if path.exists():
                    shutil.rmtree(path)
            def remote(record, action, config):
                actions.append((record["id"], action))
                if action == "inspect":
                    raise enrollment.SSHFailure("cleanup_identity", "server_cleanup", "Different installation")
                self.assertEqual(record["id"], "active")
                self.assertEqual(action, "verify")
                self.assertEqual(record["agent_digest"], enrollment.hashlib.sha256(b"active-token").hexdigest())
            with patch.object(enrollment, "CONFIG", config), patch.object(enrollment.setup, "MANAGED_SSH_DIR", root / "managed"), \
                    patch.object(enrollment.setup, "api_client", side_effect=lambda p: (enrollment.setup.load(p / "fleet.json"), api)), \
                    patch.object(enrollment, "private_directory", side_effect=lambda p: p.mkdir(parents=True, exist_ok=True)), \
                    patch.object(enrollment, "protected_tree", side_effect=remove_tree), \
                    patch.object(enrollment, "remote_cleanup", side_effect=remote), patch.object(enrollment, "remove_management_link"):
                self.assertEqual(enrollment.remove_server({"id": "old"}), 0)
            self.assertEqual(actions, [("old", "inspect"), ("active", "verify")])
            self.assertFalse(pending.exists())
            self.assertTrue((profile / "agent.json").exists())
            self.assertEqual(enrollment.setup.load(plan / "fleet.json")["hosts"], [host])

    def test_replaced_enrollment_does_not_discard_managed_ssh_key(self):
        record = {"id": "old", "ssh": "root@127.0.0.1", "alias": "wp-managed-" + "a" * 24,
                  "authorization": {"user": "root", "key": "fixture"}, "remove_key": True, "uploads": []}
        with patch.object(enrollment, "remote_cleanup") as remote:
            self.assertFalse(enrollment.verify_replaced_enrollment(pathlib.Path("unused"), {}, None, record, {}))
            remote.assert_not_called()

    def test_bulk_upload_failure_uses_verified_pull_and_chunked_profile(self):
        setup = enrollment.setup
        target = "wp-managed-" + "a" * 24
        command_calls = []
        def remote(*args, **kwargs):
            command_calls.append(args)
            if args[0] == "scp":
                raise subprocess.CalledProcessError(1, args, stderr=b"Connection reset")
            if args[-1].startswith("mktemp"):
                return "/tmp/wild-v4-abcdefgh"
        profile = pathlib.Path("profile")
        with patch.object(setup, "ssh_flags", return_value=()), patch.object(setup, "run", side_effect=remote), \
                patch.object(setup, "pull_release_bundle", return_value="b" * 64) as pull, \
                patch.object(setup, "transfer_profile_chunks") as chunks, \
                patch.object(setup.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            setup.transfer_profile({"id": "iran", "ssh": target}, profile, pathlib.Path("bundle"), "a" * 64, True)
        pull.assert_called_once()
        chunks.assert_called_once_with(profile, target, (), "/tmp/wild-v4-abcdefgh")
        self.assertTrue(any("b" * 64 in call[-1] and "sha256sum -c" in call[-1] for call in command_calls))

    def test_chunked_profile_retry_is_offset_safe_and_checksum_verified(self):
        setup = enrollment.setup
        contents = b"private-profile-data" * 130
        attempts = []
        def remote(*args, **kwargs):
            if "sha256sum" in args[-1]:
                return enrollment.hashlib.sha256(contents).hexdigest() + "  remote-file"
        def send(args, **kwargs):
            attempts.append((args[-1], kwargs["input"]))
            if len(attempts) == 1:
                raise subprocess.TimeoutExpired(args, 30)
            return subprocess.CompletedProcess(args, 0)
        with tempfile.TemporaryDirectory() as tmp:
            profile = pathlib.Path(tmp)
            (profile / "agent.json").write_bytes(contents)
            with patch.object(setup, "run", side_effect=remote), patch.object(setup.subprocess, "run", side_effect=send):
                setup.transfer_profile_chunks(profile, "target", (), "/tmp/wild-v4-abcdefgh")
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(b"".join(data for _, data in attempts[1:]), contents)
        self.assertTrue(all(len(data) <= 1024 and "private-profile-data" not in command for command, data in attempts))

    def test_release_pull_validates_official_digest_and_binary_manifest(self):
        setup = enrollment.setup
        tag, manifest = "core-v4.0.0-rc.10", "verified-manifest"
        filename = "wildpaqet-v4-linux-amd64.tar.gz"
        sha = "b" * 64
        url = f"https://github.com/infowild/WildPaqet-Tunnel/releases/download/{tag}/{filename}"
        metadata = {"tag_name": tag, "draft": False, "published_at": "published", "assets": [
            {"name": filename, "digest": "sha256:" + sha, "size": 123, "state": "uploaded", "browser_download_url": url}]}
        with tempfile.TemporaryDirectory() as tmp:
            archive = pathlib.Path(tmp) / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as package:
                for name, text in {"scripts/easy-install-v4.sh": f"tag={tag}\n", "bin/PLATFORM.txt": "linux/amd64\n", "bin/SHA256SUMS": manifest}.items():
                    data = text.encode()
                    member = tarfile.TarInfo("wildpaqet-v4/" + name)
                    member.size = len(data)
                    package.addfile(member, io.BytesIO(data))
            def opener(*args, **kwargs):
                return SimpleNamespace(open=lambda *a, **kw: io.BytesIO(json.dumps(metadata).encode()))
            with patch.object(setup.urllib.request, "build_opener", side_effect=opener), \
                    patch.object(setup, "run", side_effect=[None, manifest]) as run:
                self.assertEqual(setup.pull_release_bundle(archive, "target", (), "/tmp/wild-v4-abcdefgh"), sha)
                self.assertIn(url, run.call_args_list[0].args[-1])
                self.assertIn(sha, run.call_args_list[0].args[-1])
            with patch.object(setup.urllib.request, "build_opener", side_effect=opener), \
                    patch.object(setup, "run", side_effect=[None, "wrong-manifest"]):
                with self.assertRaisesRegex(ValueError, "manifest differs"):
                    setup.pull_release_bundle(archive, "target", (), "/tmp/wild-v4-abcdefgh")


def askpass_noexec_lab():
    """Exercise the installed helper with a real noexec runtime mount."""
    if os.geteuid() != 0 or os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise RuntimeError("AskPass test requires an isolated root mount namespace")
    with tempfile.TemporaryDirectory(prefix="wild-askpass-") as tmp:
        root = pathlib.Path(tmp)
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        helper = root / "ssh-askpass.sh"
        helper.write_bytes((ROOT / "scripts/ssh-askpass.sh").read_bytes())
        helper.chmod(0o700)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "noexec,nosuid,nodev,mode=0700", "tmpfs", str(runtime)], check=True)
        try:
            blocked_helper = runtime / "ssh-askpass.sh"
            blocked_helper.write_bytes(helper.read_bytes())
            blocked_helper.chmod(0o700)
            with patch.object(enrollment, "RUNTIME", runtime), patch.object(enrollment, "ASKPASS", blocked_helper):
                try:
                    enrollment.check_askpass()
                except enrollment.SSHFailure as error:
                    assert error.category == "ssh_askpass", error.diagnostic()
                    print("Noexec credential helper classified before authentication PASS")
                else:
                    raise AssertionError("noexec credential helper was accepted")
            with patch.object(enrollment, "RUNTIME", runtime), patch.object(enrollment, "ASKPASS", helper):
                assert enrollment.check_askpass() == helper
                print("Installed AskPass reads anonymous memory with noexec runtime PASS")
        finally:
            subprocess.run(["umount", str(runtime)], check=True)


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
        run("mount", "-t", "tmpfs", "-o", "noexec,nosuid,nodev,mode=0755", "tmpfs", "/run")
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
            enrollment.RUNTIME = pathlib.Path("/run/wildcontrol-enrollment")
            enrollment.RUNTIME.mkdir(mode=0o700)
            enrollment.setup.MANAGED_SSH_DIR = root / "managed"
            enrollment.ASKPASS = root / "ssh-askpass.sh"
            enrollment.ASKPASS.write_bytes((ROOT / "scripts/ssh-askpass.sh").read_bytes())
            enrollment.ASKPASS.chmod(0o700)
            print("SSH enrollment lab running with /run mounted noexec")
            original_keys = (authorized / "authorized_keys").read_text()
            try:
                enrollment.bootstrap(request(id="unsupported-arch", password=password, fingerprint=fingerprint),
                                     "test", ("linux/arm64",))
            except enrollment.SSHFailure as error:
                assert error.category == "architecture", error.diagnostic()
            else:
                raise AssertionError("unsupported target architecture was accepted")
            assert (authorized / "authorized_keys").read_text() == original_keys
            print("Unsupported architecture rejected before management key authorization PASS")
            for data, expected in (
                (request(id="wrong-fingerprint", password=password), "fingerprint"),
                (request(id="wrong-password", fingerprint=fingerprint, password="invalid-password"), "password"),
                (request(id="invalid-key", auth="key", password="", private_key="invalid key", fingerprint=fingerprint), "private_key"),
                (request(id="wrong-passphrase", auth="key", password="", private_key=user_key.read_text(),
                         passphrase="wrong", fingerprint=fingerprint), "private_key"),
            ):
                try:
                    enrollment.bootstrap(data, "test")
                except enrollment.SSHFailure as error:
                    assert error.category == expected, error.diagnostic()
                    print(data["id"], "classified as", expected, "PASS")
                else:
                    raise AssertionError("incorrect SSH credentials were accepted")
            assert (authorized / "authorized_keys").read_text() == original_keys
            status, error = enrollment.Service().dispatch({"action": "host_key", "host": "127.0.0.1", "port": 22223})
            assert status == 400 and "refused" in error.lower(), (status, error)
            print("Unreachable SSH port classified as connection refused PASS")
            keys_file = authorized / "authorized_keys"
            saved_keys = authorized / "saved_keys"
            keys_file.rename(saved_keys)
            keys_file.symlink_to(saved_keys)
            try:
                enrollment.bootstrap(request(id="unsafe-key-file", password=password, fingerprint=fingerprint), "test")
            except enrollment.SSHFailure as error:
                assert error.category == "public_key_registration", error.diagnostic()
                print("Unsafe authorized_keys rejected PASS")
            else:
                raise AssertionError("unsafe authorized_keys accepted")
            finally:
                keys_file.unlink()
                saved_keys.rename(keys_file)
            for data in (
                request(id="password-node", password=password, fingerprint=fingerprint),
                request(id="key-node", auth="key", password="", private_key=user_key.read_text(),
                        passphrase=passphrase, fingerprint=fingerprint),
            ):
                alias = enrollment.bootstrap(data, "test")
                public_key = enrollment.setup.managed_ssh_authorization(alias)["key"]
                assert public_key in keys_file.read_text().splitlines()
                run("ssh", *enrollment.setup.ssh_flags(alias), alias, "true")
                # Retrying with a bogus original password still works using the
                # already authorized, pinned management identity.
                retry = dict(data, auth="password", password="unused", private_key="", passphrase="")
                assert enrollment.bootstrap(retry, "test") == alias
                assert keys_file.read_text().splitlines().count(public_key) == 1
                print(data["id"], "SSH authentication and dedicated key PASS")
            cleanup_alias = "wp-managed-" + enrollment.hashlib.sha256(b"test/password-node").hexdigest()[:24]
            authorization = enrollment.setup.managed_ssh_authorization(cleanup_alias)
            record = {"id": "password-node", "ssh": cleanup_alias, "authorization": authorization,
                      "agent_digest": "", "probe_digest": "", "ca_digest": ""}
            enrollment.remote_cleanup(record, "check_key", {})
            enrollment.remote_cleanup(record, "key", {})
            assert authorization["key"] not in keys_file.read_text().splitlines()
            assert original_keys.strip() in keys_file.read_text().splitlines()
            rejected = subprocess.run(["ssh", *enrollment.setup.ssh_flags(cleanup_alias), cleanup_alias, "true"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            assert rejected.returncode == 255
            print("Removed only the dedicated management key; old login denied PASS")
            # Registration can succeed while sshd disallows public-key login.
            # Enrollment must still fail at the fresh non-interactive check.
            server.terminate()
            server.wait(timeout=10)
            with cfg.open("a") as file:
                file.write("PubkeyAuthentication no\n")
            with server_log.open("ab") as log:
                server = subprocess.Popen([str(sshd), "-D", "-e", "-f", str(cfg)], env=env,
                                          stdout=subprocess.DEVNULL, stderr=log)
            for _ in range(20):
                try:
                    enrollment.scan_host_keys("127.0.0.1", 22222)
                    break
                except enrollment.SSHFailure:
                    time.sleep(0.25)
            else:
                raise RuntimeError("test SSH listener unavailable after restart")
            try:
                enrollment.bootstrap(request(id="disabled-public-key", password=password, fingerprint=fingerprint), "test")
            except enrollment.SSHFailure as error:
                assert error.category == "public_key" and error.phase == "key_verification", error.diagnostic()
                print("Registered key rejected by sshd, blocking deployment PASS")
            else:
                raise AssertionError("deployment allowed with public-key login disabled")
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
                     binaries / "installer/fleet_update.py", binaries / "installer/ssh-askpass.sh",
                     binaries / "installer/remove-enrolled-node.py"):
            assert file.stat().st_mode & 0o077 == 0
        helper = binaries / "installer/ssh-askpass.sh"
        assert helper.stat().st_mode & 0o777 == 0o700
        with patch.object(enrollment, "ASKPASS", helper):
            assert enrollment.check_askpass() == helper
        assert ("systemctl", "enable", "--now", "wildcontrol-enrollment.service") in systemctl
        assert (units / "wildcontrol-enrollment.service").stat().st_mode & 0o777 == 0o644
        print("Verified archive cache, installer files, root-private configuration and unit activation PASS")


if __name__ == "__main__":
    if sys.argv[1:] == ["--askpass-noexec"]:
        askpass_noexec_lab()
    elif len(sys.argv) == 3 and sys.argv[1] == "--ssh-lab":
        ssh_lab(pathlib.Path(sys.argv[2]).resolve())
    elif len(sys.argv) == 3 and sys.argv[1] == "--verify-bundle":
        verify_bundle(pathlib.Path(sys.argv[2]))
    else:
        unittest.main()
