#!/usr/bin/env python3
"""Regression tests for the root-owned fleet release updater."""

import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("fleet_update", ROOT / "scripts/fleet_update.py")
update = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(update)


def release(tag):
    assets = []
    for arch in ("amd64", "arm64"):
        for suffix in ("", ".sha256"):
            assets.append({"name": f"wildpaqet-v4-linux-{arch}.tar.gz{suffix}",
                           "digest": "sha256:" + "a" * 64, "size": 20, "state": "uploaded"})
    return {"tag_name": tag, "draft": False, "published_at": "2026-12-22", "assets": assets}


class FixtureResponse(io.BytesIO):
    def geturl(self):
        return "https://github.com/infowild/WildPaqet-Tunnel/releases/download/core-v4.0.0-rc.8/asset"


class FleetUpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.plan = self.root / "plan"
        self.plan.mkdir()
        self.config = self.root / "config.json"
        self.config.write_text(json.dumps({"plan": str(self.plan)}))
        for attribute, value in (("STATE", self.root), ("CONFIG", self.config), ("GATE", self.root / "gate")):
            mocked = patch.object(update, attribute, value)
            mocked.start()
            self.addCleanup(mocked.stop)

    def test_release_selection_and_validation(self):
        current = "core-v4.0.0-rc.7"
        bad = release("core-v4.0.1")
        bad["assets"].pop()
        draft = release("core-v4.1.0")
        draft["draft"] = True
        candidates = [release(current), release("core-v4.0.0-rc.10"),
                      release("core-v4.0.0"), bad, draft]
        with patch.object(update, "installed_tag", return_value=current), patch.object(update, "github_json", return_value=candidates):
            self.assertEqual(update.check(), {"current": current, "latest": "core-v4.0.0"})
        with self.assertRaises(ValueError):
            update.version("https://untrusted.example/bundle")
        with self.assertRaises(ValueError):
            update.release_assets(bad)

    def test_download_verifies_digest_and_size(self):
        content = b"fixture archive"
        assets = {"bundle": (hashlib.sha256(content).hexdigest(), len(content))}
        with patch.object(update.urllib.request, "urlopen", return_value=FixtureResponse(content)):
            path = update.download("core-v4.0.0-rc.8", "bundle", assets, self.root)
        self.assertEqual(path.read_bytes(), content)
        with patch.object(update.urllib.request, "urlopen", return_value=FixtureResponse(b"x" * len(content))):
            with self.assertRaises(ValueError):
                update.download("core-v4.0.0-rc.8", "other", {"other": assets["bundle"]}, self.root)

    def test_launch_is_version_checked_and_serialized(self):
        current, tag = "core-v4.0.0-rc.7", "core-v4.0.0-rc.8"
        update.setup.write(self.root / "fleet-update-candidate.json",
                           {"current": current, "tag": tag, "checked": int(time.time())})
        with patch.object(update, "installed_tag", return_value=current), patch.object(update.subprocess, "run") as process:
            with self.assertRaises(ValueError):
                update.launch("core-v4.0.0-rc.6")
            job = update.launch(tag)["job"]
            self.assertEqual(job["state"], "queued")
            self.assertTrue(update.GATE.is_file())
            args = process.call_args.args[0]
            self.assertEqual(args[0], "systemd-run")
            self.assertIn("--unit=" + update.UNIT, args)
            self.assertEqual(args[-2:], ["--apply", tag])
            with self.assertRaises(ValueError):
                update.launch(tag)

    def test_interrupted_job_can_be_retried(self):
        tag = "core-v4.0.0-rc.8"
        update.write_state({"state": "upgrading", "tag": tag, "started": int(time.time()) - 90, "result": ""})
        update.GATE.write_text("active")
        with patch.object(update.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="inactive\n")):
            job = update.status()
        self.assertEqual(job["state"], "failed")
        self.assertTrue(update.eligible(tag, tag, job))
        self.assertFalse(update.GATE.exists())

    def test_apply_uses_verified_release_and_preserves_job(self):
        tag = "core-v4.0.0-rc.8"
        update.write_state({"state": "queued", "tag": tag, "started": int(time.time()), "result": "", "retry": False})
        update.GATE.write_text("active")
        def fake_download(tag, name, assets, directory):
            path = directory / name
            if name.endswith(".tar.gz"):
                with tarfile.open(path, "w:gz") as tar:
                    data = b"# fixture coordinator\n"
                    entry = tarfile.TarInfo("wildpaqet-v4/scripts/setup-v4.py")
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))
            else:
                path.write_text("a" * 64)
            return path
        with patch.object(update, "installed_tag", return_value="core-v4.0.0-rc.7"), \
                patch.object(update, "github_json", return_value=release(tag)), \
                patch.object(update, "download", side_effect=fake_download), \
                patch.object(update.setup, "api_client", return_value=({"hosts": [{"id": "test"}]}, None)), \
                patch.object(update.setup, "ssh_architectures", return_value={"test": "linux/amd64"}), \
                patch.object(update.setup, "archive_metadata", return_value=("linux/amd64", "a" * 64)), \
                patch.object(update, "load_setup") as coordinator:
            self.assertEqual(update.apply(tag), 0)
            coordinator.return_value.upgrade_fleet.assert_called_once()
        self.assertEqual(update.read_state()["state"], "succeeded")
        self.assertFalse(update.GATE.exists())

    def test_failed_checksum_does_not_upgrade(self):
        tag = "core-v4.0.0-rc.8"
        update.write_state({"state": "queued", "tag": tag, "started": int(time.time()), "result": "", "retry": False})
        update.GATE.write_text("active")
        with patch.object(update, "installed_tag", return_value="core-v4.0.0-rc.7"), \
                patch.object(update, "github_json", return_value=release(tag)), \
                patch.object(update.setup, "api_client", return_value=({"hosts": [{"id": "test"}]}, None)), \
                patch.object(update.setup, "ssh_architectures", return_value={"test": "linux/amd64"}), \
                patch.object(update, "download", side_effect=ValueError("checksum mismatch")), \
                patch.object(update, "load_setup") as coordinator:
            self.assertEqual(update.apply(tag), 1)
            coordinator.assert_not_called()
        self.assertEqual(update.read_state()["state"], "failed")
        self.assertFalse(update.GATE.exists())


if __name__ == "__main__":
    unittest.main()
