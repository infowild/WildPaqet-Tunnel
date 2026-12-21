#!/usr/bin/env python3
"""Verify that the rebuilt WildSpeed admits only the pinned peer and token."""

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
import tomllib


binary = pathlib.Path(sys.argv[1]).resolve() / "wildspeed"
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


def keypair():
    return tomllib.loads(subprocess.check_output([binary, "keygen"], text=True))


def wait_for(check, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.25)
    raise RuntimeError("WildSpeed authentication test timed out")


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


with tempfile.TemporaryDirectory(prefix="wildspeed-auth-") as directory, \
        socketserver.ThreadingTCPServer(("127.0.0.1", 28801), Echo) as tcp, \
        socketserver.UDPServer(("127.0.0.1", 28801), Datagram) as udp:
    root = pathlib.Path(directory)
    for service in (tcp, udp):
        threading.Thread(target=service.serve_forever, daemon=True).start()
    server, good, stranger = keypair(), keypair(), keypair()
    token = secrets.token_hex(32)
    children = []

    def config(role, key, peer, secret, name, port):
        text = f"""
role = "{role}"
carrier = "tcp"
token = "{secret}"
static_secret = "{key['static_secret']}"
peer_public = "{peer['public']}"
encryption = "full"
lanes = 2
dial = "entry"
control_socket = "{root / (name + '.sock')}"
"""
        if role == "exit":
            text += 'tunnel_listen = "127.0.0.1:28800"\n'
        else:
            text += 'tunnel_connect = "127.0.0.1:28800"\n'
            for datagram in ("false", "true"):
                text += f'[[forward]]\nlisten = "127.0.0.1:{port}"\ntarget = "127.0.0.1:28801"\nudp = {datagram}\n'
        path = root / (name + ".toml")
        path.write_text(text)
        path.chmod(0o600)
        return path

    def start(name, role, key, peer, secret, port=0):
        path = config(role, key, peer, secret, name, port)
        subprocess.run([binary, "check", "-c", path], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        process = subprocess.Popen([binary, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        children.append(process)
        return process

    def lanes(name):
        result = subprocess.run([binary, "status", "--socket", root / (name + ".sock"), "--json"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3)
        if result.returncode:
            return None
        return json.loads(result.stdout)["lanes_up"]

    def tcp_echo(port):
        payload = secrets.token_bytes(128)
        with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
            conn.settimeout(2)
            conn.sendall(payload)
            return conn.makefile("rb").read(len(payload)) == payload

    def udp_echo(port):
        payload = secrets.token_bytes(128)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
            conn.settimeout(2)
            conn.sendto(payload, ("127.0.0.1", port))
            return conn.recv(2048) == payload

    try:
        start("exit", "exit", server, good, token)
        wait_for(lambda: lanes("exit") == 0)
        start("wrong-token", "entry", good, server, secrets.token_hex(32), 28803)
        start("wrong-key", "entry", stranger, server, token, 28804)
        wait_for(lambda: lanes("wrong-token") == 0 and lanes("wrong-key") == 0)
        time.sleep(4)
        for name, port in (("wrong-token", 28803), ("wrong-key", 28804)):
            assert lanes(name) == 0
            try:
                delivered = tcp_echo(port)
            except OSError:
                delivered = False
            assert not delivered, "unauthenticated peer forwarded traffic"
        assert lanes("exit") == 0
        start("good", "entry", good, server, token, 28802)
        wait_for(lambda: lanes("good") == 2 and lanes("exit") == 2)
        for _ in range(3):
            assert tcp_echo(28802) and udp_echo(28802)
            assert lanes("good") == 2 and lanes("exit") == 2
            assert lanes("wrong-token") == 0 and lanes("wrong-key") == 0
            time.sleep(0.4)
        print("PASS WildSpeed rejects incorrect token and peer key while authenticated TCP/UDP pool stays healthy")
    finally:
        for process in reversed(children):
            process.terminate()
        for process in reversed(children):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        tcp.shutdown()
        udp.shutdown()
