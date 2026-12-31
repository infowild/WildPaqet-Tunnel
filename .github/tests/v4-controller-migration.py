import copy
import contextlib
import importlib.util
import json
import pathlib
import types
import unittest
from unittest import mock


root = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("migration", root / "scripts/migrate-controller-v4.py")
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)


class MigrationTest(unittest.TestCase):
    def setUp(self):
        self.config = {"admin_token": "admin", "nodes": {"source": "source-key", "removed": "old-key"}}
        self.state = {"jobs": {}, "tunnels": {}, "enrolled": {"edge": "edge-key"}, "revoked": {"removed": True}}
        self.fleet = {
            "cluster": "fleet", "controllers": ["https://panel-old.example.com:8443"],
            "hosts": [
                {"id": "source", "ssh": "root@panel-old.example.com", "roles": ["controller", "agent", "probe"]},
                {"id": "edge", "ssh": "root@edge.example.com", "roles": ["agent"]},
            ],
        }

    def test_replacement_keeps_original_node_identity(self):
        destination = "https://panel-new.example.com:9443"
        source = migration.rebase_fleet(self.fleet, destination, "replacement", "root@panel-new.example.com")
        self.assertEqual(source, ("source", "root@panel-old.example.com"))
        self.assertEqual(self.fleet["controllers"], [destination])
        self.assertEqual(self.fleet["hosts"][0]["roles"], ["agent", "probe"])
        self.assertEqual(self.fleet["hosts"][-1]["roles"], ["controller"])
        self.assertEqual(migration.active_tokens(self.config, self.state, self.fleet),
                         {"source": "source-key", "edge": "edge-key"})

    def test_source_topology_detects_mutations_but_not_traffic_updates(self):
        digest = migration.topology_fingerprint(self.config, self.state)
        updated = copy.deepcopy(self.state)
        updated["traffic"] = {"edge": {"sent": 100}}
        self.assertEqual(digest, migration.topology_fingerprint(self.config, updated))
        updated["enrolled"]["edge"] = "changed-key"
        self.assertNotEqual(digest, migration.topology_fingerprint(self.config, updated))

    def test_disallows_pending_work_and_missing_active_nodes(self):
        self.state["jobs"]["deploy"] = {"state": "pending"}
        with self.assertRaisesRegex(ValueError, "finish changes"):
            migration.read_standalone(self.config, self.state)
        self.fleet["hosts"].pop()
        with self.assertRaisesRegex(ValueError, "missing.*active Agents"):
            migration.active_tokens(self.config, self.state, self.fleet)

    def test_embedded_ssh_scripts_compile(self):
        compile(migration.AGENT_CUTOVER, "agent_cutover", "exec")
        compile(migration.FENCE_SOURCE, "fence_source", "exec")

    def test_cutover_preflights_all_agents_before_switching(self):
        events = []
        data = {
            "plan": "/private/fleet", "source": "root@panel-old.example.com",
            "relays": {"edge": 49152}, "fingerprint": "fixture",
            "url": "https://panel-new.example.com:9443", "ready_routes": [],
        }

        def load(path):
            if pathlib.Path(path) == migration.MIGRATION:
                return data
            return {"fleet.json": self.fleet, "controller.json": self.config,
                    "state.json": self.state, "profile.json": {}, "agent.json": {}}[pathlib.Path(path).name]

        def remote(target, command, **kwargs):
            if command[-1] == migration.FENCE_SOURCE:
                events.append("fence")
                return types.SimpleNamespace(stdout='["wildcontrol-controller.service"]')
            payload = json.loads(kwargs["input"])
            events.append(("apply" if payload["apply"] else "check", payload["id"], payload["relay"]))

        def wait_for(check, *_):
            self.assertTrue(check())

        api = lambda _: [{"id": "source", "online": True}, {"id": "edge", "online": True}]
        args = types.SimpleNamespace(bundles=["bundle.tar.gz"], source_fenced=False)
        with (
            mock.patch.object(migration, "private_file", side_effect=lambda path: path),
            mock.patch.object(migration, "remote", side_effect=remote),
            mock.patch.multiple(migration.setup, load=load, write=mock.DEFAULT,
                                run=mock.DEFAULT, configure_panel_enrollment=mock.DEFAULT,
                                archive_metadata=lambda _: ("linux/amd64", "digest"),
                                api_client=lambda _: (self.fleet, api),
                                wait_for=wait_for, fleet_lock=lambda _: contextlib.nullcontext(),
                                management_link=lambda *_: events.append("relay")),
        ):
            migration.cutover(args)
        self.assertEqual(events, ["fence", ("check", "source", None), "relay", ("check", "edge", 49152),
                                  ("apply", "source", None), ("apply", "edge", 49152)])
        self.assertTrue(data["complete"])


if __name__ == "__main__":
    unittest.main()
