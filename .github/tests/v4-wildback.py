#!/usr/bin/env python3
"""Exercise packaged managed engines in a disposable Linux network namespace."""

import json
import os
import pathlib
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request


BIN = pathlib.Path(sys.argv[1]).resolve()
ENGINES = ("wildpaqet", "wildguard", "wildspeed", "wildback")
WILDPAQET_ONLY = "--wildpaqet-only" in sys.argv[2:]
RUST_COMPAT = pathlib.Path(sys.argv[sys.argv.index("--rust-compat") + 1]).resolve() if "--rust-compat" in sys.argv[2:] else None
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


def wait_for(check, timeout=150):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if value := check():
                return value
        except OSError:
            pass
        time.sleep(0.4)
    raise RuntimeError("managed lab condition timed out")


with tempfile.TemporaryDirectory(prefix="wildback-managed-") as tmp:
    root = pathlib.Path(tmp)
    children, logs = [], []
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        check=True,
        capture_output=True,
    )
    env = dict(os.environ, SSL_CERT_FILE=str(cert))
    admin, probe, entry_token, exit_token = [secrets.token_hex(32) for _ in range(4)]
    tls = ssl.create_default_context(cafile=str(cert))
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 26400))

    def echo():
        try:
            while True:
                data, source = udp.recvfrom(65536)
                udp.sendto(data, source)
        except OSError:
            return

    threading.Thread(target=echo, daemon=True).start()

    def cfg(name, value):
        path = root / (name + ".json")
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return path

    def start(name, mode, config):
        log = (root / (name + ".log")).open("w+")
        logs.append(log)
        process = subprocess.Popen(
            [str(BIN / "wildcontrol"), mode, "-config", str(config)],
            env=env,
            stdout=log,
            stderr=log,
        )
        children.append(process)

    def api(path, payload=None):
        req = urllib.request.Request(
            "https://127.0.0.1:26401" + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={
                "Authorization": "Bearer " + admin,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req, context=tls, timeout=12) as response:
            return json.load(response)

    def tunnel(identifier):
        return next((t for t in api("/v1/tunnels") if t["id"] == identifier), None)

    def verified(identifier):
        t = tunnel(identifier)
        if t and t["state"] == "failed":
            raise RuntimeError(f"{identifier}: {t.get('error')}")
        return t and t["state"] == "active"

    def udp_test(port):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(10)
            sock.connect(("127.0.0.1", port))
            payload = secrets.token_bytes(1400)
            sock.send(payload)
            assert sock.recv(2048) == payload

    def tcp_test(port):
        payload = secrets.token_bytes(1024)
        request = urllib.request.Request(
            f"https://127.0.0.1:{port}/echo", data=payload,
            headers={"Authorization": "Bearer " + probe},
        )
        with urllib.request.urlopen(request, context=tls, timeout=15) as result:
            assert result.read() == payload

    try:
        start(
            "probe",
            "probe-serve",
            cfg(
                "probe",
                {
                    "listen": "127.0.0.1:26400",
                    "certificate": str(cert),
                    "key": str(key),
                    "token": probe,
                },
            ),
        )
        start(
            "controller",
            "controller",
            cfg(
                "controller",
                {
                    "listen": "127.0.0.1:26401",
                    "certificate": str(cert),
                    "key": str(key),
                    "state_file": str(root / "state.json"),
                    "admin_token": admin,
                    "nodes": {"entry": entry_token, "exit": exit_token},
                    "node_profiles": {
                        "entry": {"tunnel_host": "127.0.0.1"},
                        "exit": {
                            "tunnel_host": "127.0.0.1",
                            "probe_port": 26400,
                            "probe_token": probe,
                        },
                    },
                },
            ),
        )
        wait_for(lambda: len(api("/v1/nodes")) == 2)
        for node, token in (("entry", entry_token), ("exit", exit_token)):
            start(
                node,
                "agent",
                cfg(
                    node,
                    {
                        "id": node,
                        "token": token,
                        "controller": "https://127.0.0.1:26401",
                        "managed_root": str(root / node),
                        "engine_binaries": {
                            e: str((RUST_COMPAT if RUST_COMPAT and node == "exit" and e in ("wildguard", "wildspeed") else BIN) / e)
                            for e in ENGINES
                        },
                        "instances": [],
                        "sync_interval_seconds": 2,
                    },
                ),
            )
        wait_for(
            lambda: all(
                n["online"] and len(n.get("engines", [])) == 4 for n in api("/v1/nodes")
            )
        )
        print("PASS four managed engines advertised", flush=True)
        wait_for(lambda: all(n.get("core_version") for n in api("/v1/nodes")))
        version_request = urllib.request.Request("https://127.0.0.1:26401/v1/nodes", headers={"Authorization": "Bearer " + admin})
        with urllib.request.urlopen(version_request, context=tls, timeout=10) as response:
            assert response.headers.get("X-WildControl-Version", "").startswith("v4.")
        print("PASS compiled Controller and installed core versions are exposed", flush=True)
        # The public panel-first API needs no credentials or internal ports
        # from the operator. Both service ports are independently verified.
        assert probe not in json.dumps(api("/v1/nodes"))
        quick_request = {
            "id": "quick",
            "entry": "entry",
            "exits": ["exit"],
            "engine": "wildpaqet",
            "carrier": "stealth",
            "pool": 2,
            "tunnel_port": 26700,
            "listen_host": "127.0.0.1",
            "policy": "balanced",
            "optimize": True,
            "interval_seconds": 15,
            "mappings": [
                {"port": 26750, "target": "127.0.0.1:26400", "protocol": "both"},
                {"port": 26751, "target": "127.0.0.1:26400", "protocol": "both"},
            ],
        }
        api("/v1/services", quick_request)

        def quick_routes():
            return [
                r
                for n in api("/v1/nodes")
                if n["id"] == "entry"
                for r in n.get("routes", [])
                if r["id"].startswith("quick-") and r["ready"]
            ]

        wait_for(lambda: len(quick_routes()) == 2, timeout=150)
        for port in (26750, 26751):
            sample = secrets.token_bytes(1024)
            request = urllib.request.Request(
                f"https://127.0.0.1:{port}/echo",
                data=sample,
                headers={"Authorization": "Bearer " + probe},
            )
            with urllib.request.urlopen(request, context=tls, timeout=10) as response:
                assert response.read() == sample
            udp_test(port)
        print(
            "PASS panel-first multi-port service publishes verified TCP/UDP routes",
            flush=True,
        )
        edit_id = "quick-p26750-x1"
        def edited_tunnel():
            return next(t for t in api("/v1/tunnels") if t["id"] == edit_id)
        original = edited_tunnel()["settings"]
        api(f"/v1/tunnels/{edit_id}/edit", {**original, "pool": 4})
        wait_for(lambda: edited_tunnel()["state"] == "active" and edited_tunnel()["settings"]["pool"] == 4, timeout=180)
        wait_for(lambda: len(quick_routes()) == 2)
        udp_test(26750)
        assert edited_tunnel()["forward"] == original["entry_forward"]
        assert all(not (root / node / edit_id / "edit-backup.json").exists() for node in ("entry", "exit"))
        print("PASS in-place pool edit keeps tunnel ID, forwarding port and published route", flush=True)
        for direction, native_port in (("reverse", 26710), ("direct", 26711)):
            api(f"/v1/tunnels/{edit_id}/edit", {**edited_tunnel()["settings"], "direction": direction, "tunnel_port": native_port})
            wait_for(lambda: edited_tunnel()["state"] == "active" and edited_tunnel()["settings"]["direction"] == direction, timeout=180)
            wait_for(lambda: len(quick_routes()) == 2)
            tcp_test(26750)
            udp_test(26750)
            assert edited_tunnel()["forward"] == original["entry_forward"]
        print("PASS verified direction edits preserve the published TCP/UDP service", flush=True)
        # A valid request with unavailable certificate files must fail on the
        # Agent and restore the previous verified native pair.
        broken = {**edited_tunnel()["settings"], "carrier": "h2", "tls_mode": "custom", "dial_host": "127.0.0.1",
                  "certificate": "/etc/wildcontrol/tls/nonexistent.crt",
                  "key_file": "/etc/wildcontrol/tls/nonexistent.key"}
        api(f"/v1/tunnels/{edit_id}/edit", broken)
        try:
            wait_for(lambda: edited_tunnel()["state"] == "active" and "previous configuration verified" in edited_tunnel().get("error", ""), timeout=180)
        except RuntimeError:
            print([(j["node"], j["action"], j["state"], j.get("error", "")) for j in api("/v1/jobs") if j["instance"] == edit_id], flush=True)
            raise
        assert edited_tunnel()["carrier"] == "stealth" and edited_tunnel()["settings"]["pool"] == 4
        wait_for(lambda: len(quick_routes()) == 2)
        udp_test(26750)
        print("PASS failed in-place carrier edit restores previous configuration and route", flush=True)
        # Deleting one published port must remove only its listener and native
        # pair, then release both public and native connection ports.
        api("/v1/services/quick/remove", {"port": 26750})
        wait_for(lambda: not any(t["id"].startswith("quick-p26750-") for t in api("/v1/tunnels")), timeout=90)
        wait_for(lambda: len(quick_routes()) == 1)
        assert not any(p["route"]["id"] == "quick-p26750" for s in api("/v1/services") if s["id"] == "quick" for p in s["ports"])
        for protocol in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, protocol) as check:
                check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                check.bind(("127.0.0.1", 26750))
        for node in ("entry", "exit"):
            assert not (root / node / "quick-p26750-x1").exists()
        udp_test(26751)
        api("/v1/services/quick/remove", {})
        wait_for(lambda: not any(s["id"] == "quick" for s in api("/v1/services")), timeout=90)
        assert not any(t["id"].startswith("quick-") for t in api("/v1/tunnels"))
        assert not quick_routes()
        api("/v1/services", quick_request)
        wait_for(lambda: len(quick_routes()) == 2, timeout=150)
        for port in (26750, 26751):
            tcp_test(port)
            udp_test(port)
        api("/v1/services/quick/remove", {})
        wait_for(lambda: not any(s["id"] == "quick" for s in api("/v1/services")), timeout=90)
        print("PASS service deletion and recreation reuse both public ports and native tunnel pairs", flush=True)
        cases = [
            ("wb-tcp", "wildback", "tcp", "both"),
            ("wb-tcpmux", "wildback", "tcpmux", "tcp"),
            ("wb-ws", "wildback", "ws", "tcp"),
            ("wb-wsmux", "wildback", "wsmux", "tcp"),
            ("wb-wss", "wildback", "wss", "tcp"),
            ("wb-wssmux", "wildback", "wssmux", "tcp"),
            ("wp", "wildpaqet", "stealth", "both"),
            ("wp-h2", "wildpaqet", "h2", "both"),
            ("wp-direct", "wildpaqet", "direct", "both"),
            ("wg", "wildguard", "tcp-tls", "both"),
            ("ws", "wildspeed", "tcp", "both"),
            ("ws-reverse", "wildspeed", "tcp", "both"),
        ]
        if WILDPAQET_ONLY:
            cases = [case for case in cases if case[1] == "wildpaqet"]
        if RUST_COMPAT:
            cases = []
        original_count = len(cases)
        directions = {"ws-reverse": "reverse"}
        additional = [
            ("wildpaqet", ("stealth", "h2", "direct"), "both", ("reverse",)),
            ("wildguard", ("tcp-mux", "tcp-tls", "ws-mux", "wss"), "both", ("reverse", "direct")),
            ("wildspeed", ("tls", "ws", "wss", "quic", "quicv2", "kcp"), "both", ("direct", "reverse")),
            ("wildback", ("tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux"), "tcp", ("direct",)),
        ]
        if WILDPAQET_ONLY:
            additional = [case for case in additional if case[0] == "wildpaqet"]
        if RUST_COMPAT:
            additional = [
                ("wildguard", ("tcp-mux", "tcp-tls", "ws-mux", "wss"), "both", ("direct", "reverse")),
                ("wildspeed", ("tcp", "tls", "ws", "wss", "quic", "quicv2", "kcp"), "both", ("direct", "reverse")),
            ]
        for engine, carriers, protocol, modes in additional:
            for direction in modes:
                for carrier in carriers:
                    identifier = f"{engine}-{carrier}-{direction}"
                    selected = "both" if engine == "wildback" and carrier == "tcp" else protocol
                    cases.append((identifier, engine, carrier, selected))
                    directions[identifier] = direction
        for index, (identifier, engine, carrier, protocol) in enumerate(cases):
            base = 26500 + index * 10 if index < original_count else 28000 + (index - original_count) * 10
            req = {
                "id": identifier,
                "entry": "entry",
                "exit": "exit",
                "engine": engine,
                "carrier": carrier,
                "pool": 8 if identifier == "wp-h2" else 3,
                **({"direction": directions[identifier]} if identifier in directions else {}),
                "exit_host": "127.0.0.1",
                "exit_bind": "127.0.0.1",
                "entry_host": "127.0.0.1",
                "entry_bind": "127.0.0.1",
                "tunnel_port": base,
                "entry_forward": f"127.0.0.1:{base + 1}",
                "target": "127.0.0.1:26400",
                "protocol": protocol,
                "probe_forward": f"127.0.0.1:{base + 2}",
                "probe_target": "127.0.0.1:26400",
                "probe_url": f"https://127.0.0.1:{base + 2}",
                "probe_token": probe,
                "entry_metrics": f"127.0.0.1:{base + 3}",
                "exit_metrics": f"127.0.0.1:{base + 4}",
                "entry_transport": f"127.0.0.1:{base + 5}",
                "certificate": str(cert),
                "key_file": str(key),
                "ca_file": str(cert),
                "server_name": "127.0.0.1" if engine == "wildpaqet" and carrier in ("h2", "direct") else "",
            }
            api("/v1/tunnels", req)
            wait_for(lambda: verified(identifier))
            tcp_test(base + 1)
            if protocol == "both":
                udp_test(base + 1)
            if engine == "wildpaqet" or index >= original_count:
                def healthy_pool():
                    live = {n["id"]: i.get("telemetry", {}) for n in api("/v1/nodes") for i in n.get("instances", []) if i["id"] == identifier}
                    if len(live) != 2:
                        return False
                    # HopGuard v1 owns the Direct pool on Entry. Its native
                    # Direct exit reports 0/0 rather than a session count.
                    if engine == "wildguard" and directions.get(identifier) == "direct":
                        if live["exit"].get("total_pool") is None:
                            return False
                        assert live["exit"].get("total_pool") == 0
                        live = {"entry": live["entry"]}
                    return all(t.get("healthy_pool") == req["pool"] and t.get("total_pool") == req["pool"] for t in live.values())
                wait_for(healthy_pool, timeout=90)
                for _ in range(2):
                    tcp_test(base + 1)
                    if protocol == "both":
                        udp_test(base + 1)
                wait_for(healthy_pool, timeout=90)
            if identifier == "wp-h2":
                h2_request = req.copy()
                wait_for(lambda: any(
                    i["id"] == identifier and i.get("telemetry", {}).get("total_pool") == 8
                    and i.get("telemetry", {}).get("healthy_pool") == 8
                    for n in api("/v1/nodes") if n["id"] == "entry"
                    for i in n.get("instances", [])
                ), timeout=90)
                print("PASS H2 with IP certificate identity fills eight authenticated lanes", flush=True)
            if identifier in ("wb-tcp", "wildback-tcp-direct"):
                # An unauthenticated connection from the same address must not
                # enter the pool or obtain a forwarded destination.
                with socket.create_connection(("127.0.0.1", base), timeout=3) as rogue:
                    challenge = b""
                    while len(challenge) < 32:
                        fragment = rogue.recv(32 - len(challenge))
                        assert fragment, "server closed before issuing a challenge"
                        challenge += fragment
                    assert len(challenge) == 32
                    rogue.sendall(bytes(64))
                    assert rogue.recv(8) == b""
            print(f"PASS {identifier} verified native {protocol} traffic", flush=True)
            api(f"/v1/tunnels/{identifier}/action", {"action": "remove"})
            wait_for(lambda: tunnel(identifier) is None, timeout=90)
            for node in ("entry", "exit"):
                assert not (root / node / identifier).exists(), f"{identifier} retained native files on {node}"
            api("/v1/tunnels", req)
            wait_for(lambda: verified(identifier), timeout=150)
            tcp_test(base + 1)
            if protocol == "both":
                udp_test(base + 1)
            print(f"PASS {identifier} deleted and recreated on the same native and forward ports", flush=True)
            if index >= original_count:
                api(f"/v1/tunnels/{identifier}/action", {"action": "remove"})
                wait_for(lambda: tunnel(identifier) is None, timeout=60)

        if WILDPAQET_ONLY:
            print("PASS WildPaqet-only direction and pool regression", flush=True)
            sys.exit(0)
        if RUST_COMPAT:
            print("PASS original and security-rebuilt Rust engines interoperate in both directions", flush=True)
            sys.exit(0)

        bad_h2 = {
            **h2_request,
            "id": "wp-h2-bad-name",
            "pool": 1,
            "tunnel_port": 26630,
            "entry_forward": "127.0.0.1:26631",
            "probe_forward": "127.0.0.1:26632",
            "probe_url": "https://127.0.0.1:26632",
            "entry_metrics": "127.0.0.1:26633",
            "exit_metrics": "127.0.0.1:26634",
            "server_name": "wrong.example.test",
        }
        api("/v1/tunnels", bad_h2)
        wait_for(lambda: any(
            t["id"] == "wp-h2-bad-name" and t["state"] == "failed"
            for t in api("/v1/tunnels")
        ), timeout=150)
        failures = [
            j for j in api("/v1/jobs")
            if j["instance"] == "wp-h2-bad-name" and j["node"] == "entry"
            and j["action"] == "deploy" and j["state"] == "failed"
        ]
        assert failures, "missing failed H2 deployment"
        failure_log = failures[0].get("inspection", {}).get("logs", "")
        assert "x509" in failure_log and "wrong.example.test" in failure_log, "missing redacted H2 certificate failure diagnostic"
        print("PASS failed H2 certificate verification reports the underlying error", flush=True)

        bad_cert, bad_key = root / "untrusted.pem", root / "untrusted.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=Untrusted CA",
                "-keyout",
                str(bad_key),
                "-out",
                str(bad_cert),
            ],
            check=True,
            capture_output=True,
        )
        # A live, correctly configured WSS server must reject the exit's
        # mismatched trust root and leave neither new instance deployed.
        for direction, port in (("reverse", 26620), ("direct", 27620)):
            identifier = "bad-wss-" + direction
            api(
                "/v1/tunnels",
                dict(
                    req, id=identifier, engine="wildback", carrier="wss", protocol="tcp",
                    direction=direction, ca_file=str(bad_cert), tunnel_port=port,
                    entry_forward=f"127.0.0.1:{port + 1}",
                    probe_forward=f"127.0.0.1:{port + 2}",
                    probe_url=f"https://127.0.0.1:{port + 2}",
                    entry_metrics=f"127.0.0.1:{port + 3}",
                    exit_metrics=f"127.0.0.1:{port + 4}",
                ),
            )
            wait_for(lambda: tunnel(identifier)["state"] == "failed")
            wait_for(lambda: all(i["id"] != identifier for n in api("/v1/nodes") for i in n.get("instances", [])))
            if direction == "direct":
                failure_logs = [job.get("inspection", {}).get("logs", "") for job in api("/v1/jobs") if job["instance"] == identifier]
                assert any("x509" in log for log in failure_logs), "missing Direct WSS certificate diagnostic"
            print(f"PASS WSS {direction} rejects untrusted server certificate and rolls back", flush=True)

        def telemetry():
            all_nodes = api("/v1/nodes")
            return [
                i
                for n in all_nodes
                for i in n.get("instances", [])
                if i["id"] == "wb-tcp"
                and i.get("telemetry", {}).get("tx_bytes", 0) > 0
                and i.get("telemetry", {}).get("rx_bytes", 0) > 0
            ]

        checks = wait_for(lambda: telemetry() if len(telemetry()) == 2 else None)
        assert all(
            i["telemetry"]["total_pool"] == 3
            and 0 <= i["telemetry"]["healthy_pool"] <= 3
            for i in checks
        )
        print(
            "PASS WildBack directional telemetry, observed pool and target", flush=True
        )
        api(
            "/v1/routes",
            {
                "id": "mixed",
                "node": "entry",
                "listen": "127.0.0.1:26650",
                "protocol": "both",
                "candidates": [{"instance": "wb-tcp"}, {"instance": "wp"}],
                "policy": "balanced",
                "optimize": True,
                "interval_seconds": 15,
            },
        )
        route = lambda: next(
            (
                r
                for n in api("/v1/nodes")
                if n["id"] == "entry"
                for r in n.get("routes", [])
                if r["id"] == "mixed"
            ),
            None,
        )
        active = wait_for(lambda: route() and route().get("active"))
        udp_test(26650)
        job = api("/v1/jobs", {"node": "exit", "instance": active, "action": "stop"})
        wait_for(
            lambda: any(
                j["id"] == job["id"] and j["state"] == "succeeded"
                for j in api("/v1/jobs")
            )
        )
        wait_for(
            lambda: route() and route().get("active") and route()["active"] != active
        )
        udp_test(26650)
        print(
            "PASS stable TCP/UDP route fails over between WildBack and WildPaqet",
            flush=True,
        )
        remove = api("/v1/routes/mixed/remove", {"node": "entry"})
        wait_for(
            lambda: any(
                j["id"] == remove["id"] and j["state"] == "succeeded"
                for j in api("/v1/jobs")
            )
        )
        wait_for(lambda: route() is None)
        api("/v1/tunnels/wb-wss/action", {"action": "stop"})
        wait_for(lambda: tunnel("wb-wss")["state"] == "stopped")
        api("/v1/tunnels/wb-wss/action", {"action": "start"})
        wait_for(lambda: verified("wb-wss"))
        api("/v1/tunnels/wb-wss/action", {"action": "remove"})
        wait_for(lambda: not any(t["id"] == "wb-wss" for t in api("/v1/tunnels")))
        for node in ("entry", "exit"):
            assert not (root / node / "wb-wss").exists()
        print("PASS WildBack stop/start/reverify/remove", flush=True)
    except Exception:
        try:
            print(
                [(t["id"], t["state"], t.get("error")) for t in api("/v1/tunnels")],
                flush=True,
            )
        except Exception:
            pass
        for path in root.glob("*/**/engine.log"):
            text = path.read_text(errors="replace")[-1200:]
            for secret in (admin, probe, entry_token, exit_token):
                text = text.replace(secret, "[redacted]")
            print(path.name, text, flush=True)
        raise
    finally:
        udp.close()
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
        for child in reversed(children):
            try:
                child.wait(timeout=6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        for log in logs:
            log.close()
