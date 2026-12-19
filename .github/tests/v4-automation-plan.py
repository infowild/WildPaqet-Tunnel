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
