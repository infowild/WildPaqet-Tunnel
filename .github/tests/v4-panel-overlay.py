#!/usr/bin/env python3
"""Exercise the packaged Controller upgrade with an existing HTTPS overlay."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from unittest.mock import patch
from urllib.request import urlopen


HOST = "panel.example.test"
ASSETS = {"/": "index.html", "/panel.css": "panel.css", "/panel.js": "panel.js"}
CONTROLLER = "wildcontrol-controller"


@contextmanager
def overlay_endpoint(directory, certificate, key):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = directory / ASSETS[self.path]
            data = path.read_bytes()
            if self.server.stale_script and path.name == "panel.js":
                data = self.server.stale_script
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.stale_script = None
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def check_upgrade(bundle, previous, directory, *, legacy=False):
    upgrade = runpy.run_path(str(bundle / "scripts/setup-v4.py"))["upgrade_local"]
    prepare = runpy.run_path(str(bundle / "scripts/panel_overlay.py"))["prepare"]
    settings = upgrade.__globals__
    helper = prepare.__wrapped__.__globals__
    installed, etc, base = (directory / name for name in ("bin", "etc", "wildpanel-ui"))
    ui = base / "ui"
    for path in (installed, etc, base, ui):
        path.mkdir()
    old_binary = installed / "wildcontrol"
    with tarfile.open(previous) as archive:
        for name in ("wildcontrol", *settings["ENGINES"]):
            with archive.extractfile(f"wildpaqet-v4/bin/{name}") as source:
                with (installed / name).open("wb") as destination:
                    shutil.copyfileobj(source, destination)
            (installed / name).chmod(0o755)
    old_version = subprocess.check_output([old_binary, "--version"])
    new_version = subprocess.check_output([bundle / "bin/wildcontrol", "--version"])
    assert old_version != new_version

    certificate, key = etc / "fleet-ca.crt", etc / "controller.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST},IP:127.0.0.1",
        "-keyout", str(key), "-out", str(certificate),
    ], check=True, capture_output=True)
    trust = ssl.create_default_context(cafile=str(certificate))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    state = etc / "controller-state.json"
    config = etc / "controller.json"
    config.write_text(json.dumps({
        "listen": f"127.0.0.1:{port}",
        "certificate": str(certificate), "key": str(key), "state_file": str(state),
        "admin_token": "test-admin-" + "0" * 48,
        "nodes": {"test-node": "test-node-" + "1" * 48},
    }))
    original_config = config.read_bytes()
    process = None
    restarts = []
    real_run = subprocess.run
    run = settings["run"]
    active = True
    fail_front_verification = False

    def read_controller(path):
        with urlopen(f"https://127.0.0.1:{port}{path}", context=trust, timeout=2) as response:
            return response.read()

    def stop():
        nonlocal process
        if process:
            process.terminate()
            process.wait(timeout=10)
            process = None

    def start():
        nonlocal process
        process = subprocess.Popen([old_binary, "controller", "-config", config])
        deadline = time.monotonic() + 8
        while process.poll() is None:
            try:
                read_controller("/healthz")
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("fixture Controller failed to start")
                time.sleep(0.05)
        raise RuntimeError("fixture Controller exited before startup")

    def fixture_run(*args, **kwargs):
        if args[0] != "systemctl":
            return run(*args, **kwargs)
        if args == ("systemctl", "is-active", "--quiet", CONTROLLER):
            assert process is not None and process.poll() is None
        elif args == ("systemctl", "stop", CONTROLLER):
            stop()
        elif args == ("systemctl", "start", CONTROLLER):
            start()
            version = subprocess.check_output([old_binary, "--version"])
            restarts.append(version)
            front.stale_script = (
                b"// stale frontend fixture\n" if fail_front_verification and version == new_version else None
            )
        else:
            raise AssertionError(f"unexpected service operation: {args}")

    def fixture_subprocess(args, **kwargs):
        if args == ["systemctl", "is-active", "--quiet", "wildpanel-ui.service"]:
            return subprocess.CompletedProcess(args, 0 if active else 3)
        return real_run(args, **kwargs)

    try:
        start()
        packaged = helper["hashes"](helper["read_ui"](bundle / "deploy/panel-ui", installed=False))
        for url, name in ASSETS.items():
            (ui / name).write_bytes(read_controller(url))
        legacy_digests = helper["LEGACY"]
        if legacy:
            # Simulate a recognized standalone overlay that differs from the built-in UI.
            (ui / "panel.js").write_bytes(b"// test legacy overlay\n")
        old_ui = helper["hashes"](helper["read_ui"](ui))
        if legacy:
            legacy_digests = (*legacy_digests, old_ui)
        with overlay_endpoint(ui, certificate, key) as front:
            front_port = front.server_address[1]
            (base / "Caddyfile").write_text(
                f"{{\n  default_sni {HOST}\n}}\n:{front_port} {{\n  root * {ui}\n}}\n"
            )
            with patch.dict(settings, ROOT=bundle, ETC=etc, BIN=installed, run=fixture_run), \
                 patch.dict(helper, BASE=base, LEGACY=legacy_digests), \
                 patch.object(runpy, "run_path", return_value={"prepare": prepare}), \
                 patch.object(subprocess, "run", side_effect=fixture_subprocess):
                # Stale front-end content during verification must roll back both parts.
                fail_front_verification = True
                try:
                    upgrade()
                except RuntimeError as error:
                    assert "previous binaries restored" in str(error)
                    assert "Caddy did not serve the" in str(error.__cause__)
                else:
                    raise AssertionError("stale overlay was accepted")
                assert restarts == [new_version, old_version]
                assert helper["served_hashes"](HOST, front_port, trust) == old_ui
                assert helper["hashes"](helper["read_ui"](ui)) == old_ui
                assert not (base / ".wildcontrol-ui-release").exists()

                fail_front_verification = False
                upgrade()
                assert restarts == [new_version, old_version, new_version]
                assert helper["served_hashes"](HOST, front_port, trust) == packaged
                assert helper["served_hashes"](HOST, port, trust) == packaged
                backups = list(base.glob("ui.before-upgrade-*"))
                if old_ui == packaged:
                    assert not backups
                else:
                    (backup,) = backups
                    assert helper["hashes"](helper["read_ui"](backup)) == old_ui
                assert config.read_bytes() == original_config
                upgrade()
                assert len(restarts) == 3
                assert tuple(json.loads((base / ".wildcontrol-ui-release").read_text())) == packaged
                active = False
                with prepare(bundle / "deploy/panel-ui", etc) as callback:
                    assert callback is None
    finally:
        stop()


if __name__ == "__main__":
    for legacy in (False, True):
        with tempfile.TemporaryDirectory(prefix="wild-panel-upgrade-") as temporary:
            check_upgrade(Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(temporary), legacy=legacy)
    print("Verified Controller and overlay activation, rollback, and retry from the previous built-in and legacy UIs.")
