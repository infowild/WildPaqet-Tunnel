#!/usr/bin/env python3
"""Regression for validated, private, repeatable plans (no remote writes)."""

import hashlib
import importlib.util
import json
import os
import pathlib
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("setup_v4", ROOT / "scripts/setup-v4.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class PlanTest(unittest.TestCase):
    def test_panel_enrollment_builds_verified_profile_and_relay(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            inventory = base / "inventory.json"
            plan = base / "fleet"
            setup.write(inventory, {
                "cluster": "test-join", "controller_port": 10443, "probe_port": 25100,
                "panel_domain": "panel.example.com", "panel_email": "user@example.com",
                "hosts": [{"id": "usa", "address": "192.0.2.10", "ssh": "root@192.0.2.10", "roles": ["controller", "agent", "probe"]}],
            })
            setup.prepare(inventory, plan)
            cfg = setup.load(plan / "fleet.json")
            selection = base / "selection.json"
            claim = {}
            def api(path, payload=None):
                if path == "/v1/onboarding/inspect":
                    return {"id": "iran", "tunnel_host": "iran.example.com", "ssh": "root@198.51.100.1"}
                if path == "/v1/onboarding/claim":
                    claim.update(payload)
                    return {"id": "iran"}
                if path == "/v1/nodes":
                    return [{"id": "iran", "online": True, "probe_configured": True}]
                self.fail(f"unexpected API call {path}")
            def transfer(node, profile, archive, digest, dependencies, upload_record=None):
                self.assertEqual(upload_record, plan / ".onboarding" / "iran" / "join.json")
                self.assertEqual(node["id"], "iran")
                self.assertEqual(setup.load(profile / "agent.json")["controller"], "https://panel.example.com:49152")
                self.assertEqual(setup.load(profile / "profile.json")["management_hostname"], "panel.example.com")
                self.assertEqual(setup.load(profile / "probe-server.json")["token"], claim["profile"]["probe_token"])
                self.assertTrue((profile / "engine.key").is_file())
                self.assertFalse((profile / "join.json").exists())
            actual_run = setup.run
            def remote_run(*args, **kwargs):
                if args[0] == "ssh":
                    return ""
                return actual_run(*args, **kwargs)
            with (
                mock.patch.object(setup.os, "geteuid", return_value=0),
                mock.patch.object(setup, "api_client", return_value=(cfg, api)),
                mock.patch.object(setup.getpass, "getpass", return_value="a" * 64),
                mock.patch.object(setup, "ensure_ssh_access"),
                mock.patch.object(setup, "ssh_architectures", return_value={"iran": "linux/amd64"}),
                mock.patch.object(setup, "archive_metadata", return_value=("linux/amd64", "digest")),
                mock.patch.object(setup, "run", side_effect=remote_run),
                mock.patch.object(setup, "management_health", return_value=False),
                mock.patch.object(setup, "management_link") as relay,
                mock.patch.object(setup, "transfer_profile", side_effect=transfer),
            ):
                setup.enrollment_prepare(plan, selection)
                setup.enrollment_deploy(plan, selection, base / "archive")
                relay.assert_called_once()
            self.assertEqual(claim["profile"]["reserved_ports"], [49152])
            self.assertEqual({n["id"] for n in setup.load(plan / "fleet.json")["hosts"]}, {"usa", "iran"})
            self.assertFalse((plan / ".onboarding" / "iran").exists())

    def test_easy_install_only_servers(self):
        answers = iter(
            [
                "192.0.2.10",
                "",
                "",
                "9443",
                "panel.example.com",
                "admin@example.com",
                "/var/www/wildcontrol-acme",
                "",
                "",
                "",
            ]
        )
        inventory = setup.easy_inventory(lambda _: next(answers))
        self.assertEqual(len(inventory["hosts"]), 1)
        self.assertTrue(inventory["easy_install"])
        self.assertNotIn("tunnels", inventory)
        with tempfile.TemporaryDirectory() as tmp:
            source, plan = (
                pathlib.Path(tmp) / "inventory.json",
                pathlib.Path(tmp) / "fleet",
            )
            setup.write(source, inventory)
            setup.prepare(source, plan)
            fleet = setup.load(plan / "fleet.json")
            self.assertEqual(fleet["tunnels"], [])
            self.assertEqual(fleet["routes"], [])
            controller = setup.load(plan / "entry/controller.json")
            self.assertEqual(controller["listen"], "0.0.0.0:9443")
            self.assertEqual(
                controller["certificate"], "/etc/wildcontrol/controller-acme.pem"
            )
            self.assertEqual(fleet["controllers"], ["https://panel.example.com:9443"])
            self.assertEqual(
                setup.load(plan / "entry/profile.json")["acme"]["domain"],
                "panel.example.com",
            )
            self.assertEqual(
                setup.load(plan / "entry/profile.json")["acme"]["webroot"],
                "/var/www/wildcontrol-acme",
            )
            self.assertEqual(
                controller["node_profiles"]["entry"]["reserved_ports"], [9443, 80]
            )
            for node in ("entry",):
                profile = controller["node_profiles"][node]
                probe = setup.load(plan / node / "probe-server.json")
                self.assertEqual(profile["probe_token"], probe["token"])
                self.assertEqual(profile["probe_port"], 25100)
                self.assertEqual(
                    setup.load(plan / node / "agent.json")["health_listen"],
                    "127.0.0.1:26000",
                )
        with mock.patch.object(
            setup, "run", side_effect=["Linux x86_64"]
        ):
            self.assertEqual(
                setup.ssh_architectures(inventory["hosts"]),
                {"entry": "linux/amd64"},
            )

    def test_first_tunnel_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            plan = pathlib.Path(tmp) / "first"
            setup.prepare(ROOT / "deploy/examples/fleet-first-tunnel.json", plan)
            fleet = setup.load(plan / "fleet.json")
            self.assertEqual(len(fleet["hosts"]), 2)
            self.assertEqual(len(fleet["controllers"]), 1)
            self.assertEqual(
                {t["engine"] for t in fleet["tunnels"]}, {"wildpaqet", "wildguard"}
            )
            self.assertEqual(fleet["routes"][0]["listen"], "0.0.0.0:8444")
            self.assertTrue(fleet["routes"][0]["optimize"])

    def test_connection_direction_reservations_and_certificate_identity(self):
        inventory = setup.load(ROOT / "deploy/examples/fleet-first-tunnel.json")
        wp, wg = inventory["tunnels"]
        wp.update(direction="reverse", carrier="h2")
        wg.update(direction="reverse", entry_transport="127.0.0.1:19115")
        inventory["tunnels"].append({
            **wp, "id": "first-wb", "engine": "wildback", "carrier": "wssmux",
            "direction": "direct", "entry_forward": "127.0.0.1:18121",
            "probe_forward": "127.0.0.1:18122",
        })
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "inventory.json"
            setup.write(source, inventory)
            setup.prepare(source, root / "fleet")
            configured = {t["id"]: t for t in setup.load(root / "fleet/fleet.json")["tunnels"]}
            self.assertEqual(configured["first-wp"]["server_name"], "192.0.2.10")
            self.assertEqual(configured["first-wb"]["server_name"], "198.51.100.20")
            self.assertEqual(configured["first-wg"]["entry_transport"], "127.0.0.1:19115")
            wg["entry_transport"] = wg["entry_forward"]
            setup.write(source, inventory)
            with self.assertRaises(ValueError):
                setup.prepare(source, root / "conflict")

    def test_running_release_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            staged = root / "bin"
            installed = root / "installed"
            staged.mkdir()
            installed.mkdir()
            for binary in ("wildcontrol", *setup.ENGINES):
                (staged / binary).write_bytes(b"release")
                (installed / binary).write_bytes(b"release")
            with (
                mock.patch.object(setup, "ROOT", root),
                mock.patch.object(setup, "BIN", str(installed)),
                mock.patch.object(setup.subprocess, "run") as status,
            ):
                status.return_value.returncode = 0
                setup.assert_running_release()
                (installed / "wildback").write_bytes(b"older release")
                with self.assertRaisesRegex(
                    RuntimeError, "active WildControl release differs"
                ):
                    setup.assert_running_release()
                status.return_value.returncode = 3
                setup.assert_running_release()

    def test_archive_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            archive = root / "bundle.tar.gz"
            manifest = root / "PLATFORM.txt"
            manifest.write_text("linux/amd64\n")
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(manifest, arcname="wildpaqet-v4/bin/PLATFORM.txt")
            checksum = archive.with_name(archive.name + ".sha256")
            checksum.write_text("")
            with self.assertRaisesRegex(ValueError, "archive checksum mismatch"):
                setup.archive_metadata(archive)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksum.write_text(f"{digest}  {archive.name}\n")
            with self.assertRaisesRegex(ValueError, "incomplete deployment archive"):
                setup.archive_metadata(archive)
            with tarfile.open(archive, "w:gz") as tar:
                for name in (
                    "wildcontrol",
                    *setup.ENGINES,
                    "PLATFORM.txt",
                    "SHA256SUMS",
                ):
                    tar.add(manifest, arcname="wildpaqet-v4/bin/" + name)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksum.write_text(f"{digest}  {archive.name}\n")
            self.assertEqual(setup.archive_metadata(archive), ("linux/amd64", digest))
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(manifest, arcname="wildpaqet-v4/../escape")
            checksum.write_text(hashlib.sha256(archive.read_bytes()).hexdigest())
            with self.assertRaisesRegex(ValueError, "unsafe deployment archive"):
                setup.archive_metadata(archive)

    def test_remote_prerequisites(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name in ("systemctl", "tar", "gzip", "sha256sum", "mktemp", "id"):
                script = root / name
                script.write_text(
                    "#!/bin/sh\nexit 0\n" if name != "id" else "#!/bin/sh\necho 0\n"
                )
                script.chmod(0o755)
            apt = root / "apt-get"
            apt.write_text(
                f'#!/bin/sh\nif [ "$1" = install ]; then printf "#!/bin/sh\\nexit 0\\n" > "{root}/python3"; /bin/chmod +x "{root}/python3"; fi\n'
            )
            apt.chmod(0o755)
            env = dict(os.environ, PATH=str(root))
            result = subprocess.run(
                ["/bin/sh", "-c", setup.remote_prerequisites_command(False)],
                env=env,
                capture_output=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Missing target command: python3", result.stderr)
            result = subprocess.run(
                ["/bin/sh", "-c", setup.remote_prerequisites_command(True)],
                env=env,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "python3").is_file())

    def test_private_fleet_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            inv = json.loads((ROOT / "deploy/examples/fleet.json").read_text())
            ca = directory / "db-ca.crt"
            ca.write_text("fixture CA")
            inv["database"]["ca_file"] = str(ca)
            inv["database"]["dsn"] = inv["database"]["dsn"].replace(
                "REPLACE_PASSWORD", "fixture-secret"
            )
            path = directory / "inventory.json"
            path.write_text(json.dumps(inv))
            plan = directory / "private"
            setup.prepare(path, plan)
            a = setup.load(plan / "controller-a/controller.json")
            b = setup.load(plan / "controller-b/controller.json")
            self.assertEqual(a["admin_token"], b["admin_token"])
            self.assertEqual(a["database"], b["database"])
            entry = setup.load(plan / "entry-a/agent.json")
            self.assertEqual(entry["token"], a["nodes"]["entry-a"])
            self.assertEqual(len(entry["controllers"]), 2)
            self.assertEqual(set(entry["engine_binaries"]), set(setup.ENGINES))
            self.assertEqual(entry["entry_vips"], {"service": "10.30.0.100"})
            self.assertFalse((plan / "entry-a/ca.key").exists())
            self.assertEqual(os.stat(plan).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(plan / "fleet.json").st_mode & 0o777, 0o600)
            fleet = setup.load(plan / "fleet.json")
            self.assertEqual(fleet["tunnels"][-1]["engine"], "wildback")
            self.assertEqual(fleet["tunnels"][-1]["entry_host"], "10.30.0.12")
            with self.assertRaises(FileExistsError):
                setup.prepare(path, plan)

    def test_reject_port_conflict_and_vrrp_mismatch(self):
        inv = json.loads((ROOT / "deploy/examples/fleet.json").read_text())
        nodes = {n["id"]: n for n in inv["hosts"]}
        tunnels = inv["tunnels"]
        for t in tunnels:
            t["entry_bind"] = t["exit_bind"] = "0.0.0.0"
            t["probe_target"] = "127.0.0.1:25100"
        setup.validate_topology(nodes, tunnels, inv["entry_groups"], [], 8443, 25100)
        tunnels[1]["entry_forward"] = tunnels[0]["entry_forward"]
        with self.assertRaises(ValueError):
            setup.validate_topology(
                nodes, tunnels, inv["entry_groups"], [], 8443, 25100
            )
        tunnels[1]["entry_forward"] = "127.0.0.1:27111"
        nodes["entry-b"]["vrrp"][0]["router_id"] = 99
        with self.assertRaises(ValueError):
            setup.validate_topology(
                nodes, tunnels, inv["entry_groups"], [], 8443, 25100
            )


if __name__ == "__main__":
    unittest.main()
