#!/usr/bin/env python3
"""Exercise the raw WildPaqet carrier on a disposable veth pair."""

import json
import pathlib
import secrets
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


BIN = pathlib.Path(sys.argv[1]).resolve() / "wildpaqet"


def ip(*args):
    subprocess.run(["ip", *args], check=True)


ip("link", "set", "lo", "up")
ip("link", "add", "wp-raw-a", "type", "veth", "peer", "name", "wp-raw-b")
for interface, mac in (("wp-raw-a", "02:00:00:00:00:01"), ("wp-raw-b", "02:00:00:00:00:02")):
    ip("link", "set", "dev", interface, "address", mac)
    ip("link", "set", "dev", interface, "up")
# The crafted IP addresses are intentionally not configured in the kernel.
# This keeps host TCP processing out of the pcap-to-pcap data path.


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def wait_for(check, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.2)
    raise RuntimeError("raw tunnel readiness timeout")


def test_traffic(port):
    data = secrets.token_bytes(1400)
    with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
        conn.sendall(data)
        assert conn.makefile("rb").read(len(data)) == data
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.sendto(data, ("127.0.0.1", port))
        assert sock.recv(2048) == data


def traffic_ready(port):
    try:
        test_traffic(port)
        return True
    except (OSError, AssertionError):
        return False


with socketserver.ThreadingTCPServer(("127.0.0.1", 31000), TCP) as tcp, socketserver.UDPServer(("127.0.0.1", 31000), UDP) as udp:
    tcp.daemon_threads = True
    for service in (tcp, udp):
        threading.Thread(target=service.serve_forever, daemon=True).start()
    for reverse in (False, True):
        with tempfile.TemporaryDirectory(prefix="wildpaqet-raw-") as temp:
            root = pathlib.Path(temp)
            secret = secrets.token_hex(32)
            replacement_secret = secrets.token_hex(32)
            transport = {"protocol": "kcp", "conn": 2, "kcp": {"mode": "fast", "block": "aes-128-gcm", "key": secret, "smuxkalive": 2, "smuxktimeout": 8}}
            listener = "entry" if reverse else "exit"
            dialer = "exit" if reverse else "entry"
            port = 31010 + int(reverse) * 10
            native = {}
            for node, interface, address, peer, mac in (
                ("entry", "wp-raw-a", "198.18.0.1", "198.18.0.2", "02:00:00:00:00:02"),
                ("exit", "wp-raw-b", "198.18.0.2", "198.18.0.1", "02:00:00:00:00:01"),
            ):
                role = "server" if node == listener else "client"
                config = {
                    "role": role, "reverse": reverse, "log": {"level": "warn"}, "transport": transport,
                    "network": {"interface": interface, "ipv4": {"addr": f"{address}:{port if node == listener else 0}", "router_mac": mac}},
                }
                if role == "server":
                    config["listen"] = {"addr": f"{address}:{port}"}
                else:
                    config["server"] = {"addr": f"{peer}:{port}"}
                if node == "entry":
                    config["forward"] = [{"listen": f"127.0.0.1:{port + 1}", "target": "127.0.0.1:31000", "protocol": p} for p in ("tcp", "udp")]
                path = root / (node + ".yaml")
                path.write_text(json.dumps(config))
                native[node] = path

            processes = {}

            def start(node):
                status = root / (node + ".json")
                status.unlink(missing_ok=True)
                with (root / (node + ".log")).open("a") as log:
                    processes[node] = subprocess.Popen([str(BIN), "run", "-c", str(native[node]), "--status-file", str(status)], stdout=log, stderr=log)

            def health(node):
                status = root / (node + ".json")
                return json.loads(status.read_text())["healthy_pool"] if status.exists() else 0

            def stop(node):
                process = processes.pop(node)
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

            try:
                start(listener)
                wait_for(lambda: (root / (listener + ".json")).exists())
                start(dialer)
                wait_for(lambda: health("entry") == 2 and health("exit") == 2)
                wait_for(lambda: traffic_ready(port + 1))
                # Break the transport session and verify the same entry forward
                # recovers without recreating the application listener.
                restart = dialer if reverse else listener
                stop(restart)
                start(restart)
                wait_for(lambda: traffic_ready(port + 1))
                wait_for(lambda: health("entry") == 2 and health("exit") == 2)
                # Recreate both ends with a fresh key and the same addresses
                # and ports after the original pair has fully stopped.
                stop(dialer)
                stop(listener)
                for config_path in native.values():
                    config = json.loads(config_path.read_text())
                    config["transport"]["kcp"]["key"] = replacement_secret
                    config_path.write_text(json.dumps(config))
                start(listener)
                wait_for(lambda: (root / (listener + ".json")).exists())
                start(dialer)
                wait_for(lambda: health("entry") == 2 and health("exit") == 2)
                wait_for(lambda: traffic_ready(port + 1))
                print(f"PASS raw KCP {'reverse' if reverse else 'direct'} TCP, UDP, pool, reconnect and recreation", flush=True)
            except Exception:
                for log in root.glob("*.log"):
                    print(log.name, log.read_text().replace(secret, "[redacted]").replace(replacement_secret, "[redacted]"))
                raise
            finally:
                for node in list(processes):
                    stop(node)
