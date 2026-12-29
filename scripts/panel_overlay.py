"""Refresh an existing wildpanel-ui Caddy overlay during a verified upgrade."""

import contextlib
import ctypes
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import tempfile


BASE = Path("/opt/wildpanel-ui")
FILES = ("index.html", "panel.css", "panel.js")
# The original standalone overlay and the RC19 companion and built-in panels.
LEGACY = (
    (
        "1e2817575502fa78c7df2fb357e4f2f32e32693d1791b081110814ee58312392",
        "939cacf31448a5d373a753c746284a05978ff7abe54ebf4c72c437d3340829e8",
        "4eda4666b9f21002a7d90601e7851b07932edc5e425eb004e91af4cad8096358",
    ),
    (
        "a19f5b364fc46c29c70e02e08a46359d05d2bfea29339674572086677b6ac841",
        "571a145dcd6634e9851579a179f9c8c3639f35ce8f23c89f245ff205735cdada",
        "990d74a2acb3e325e0a38941acbde4d81df5e9f00ee90aebd64b1316068f3093",
    ),
    (
        "a19f5b364fc46c29c70e02e08a46359d05d2bfea29339674572086677b6ac841",
        "571a145dcd6634e9851579a179f9c8c3639f35ce8f23c89f245ff205735cdada",
        "3241cf102291767ab5f552c49fa119673860648e0e71dc7bc1b93b2093885cfd",
    ),
)
MAX_ASSET_BYTES = 2 << 20


def verify_owned(path, expected_type):
    info = path.lstat()
    if not expected_type(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"unexpected panel overlay path or permissions: {path}")


def read_ui(path, installed=True):
    if installed:
        verify_owned(path, stat.S_ISDIR)
    elif path.is_symlink() or not path.is_dir():
        raise ValueError("missing verified package UI directory")
    if {entry.name for entry in path.iterdir()} != set(FILES):
        raise ValueError("unexpected files in the panel overlay directory")
    contents = {}
    for name in FILES:
        file = path / name
        if installed:
            verify_owned(file, stat.S_ISREG)
        elif file.is_symlink() or not file.is_file():
            raise ValueError(f"invalid packaged panel asset: {name}")
        with file.open("rb") as stream:
            contents[name] = stream.read(MAX_ASSET_BYTES + 1)
        if not 0 < len(contents[name]) <= MAX_ASSET_BYTES:
            raise ValueError(f"invalid panel overlay asset size: {name}")
    return contents


def hashes(contents):
    return tuple(hashlib.sha256(contents[name]).hexdigest() for name in FILES)


def endpoints(base, config):
    caddy = base / "Caddyfile"
    verify_owned(caddy, stat.S_ISREG)
    text = caddy.read_text()
    hosts = re.findall(r"(?m)^[ 	]*default_sni[ 	]+([A-Za-z0-9][A-Za-z0-9.-]{0,252})[ 	]*$", text)
    fronts = re.findall(r"(?m)^:([0-9]+)[ 	]*\{[ 	]*$", text)
    root = re.escape(str(base / "ui"))
    if len(hosts) != 1 or len(fronts) != 1 or not re.search(rf"(?m)^[ 	]*root[ 	]+\*[ 	]+{root}[ 	]*$", text):
        raise ValueError("wildpanel-ui is not using the recognized Caddy layout")
    controller = json.loads(config.read_text())["listen"].rsplit(":", 1)[1]
    if not re.fullmatch(r"[0-9]{1,5}", controller) or len(fronts[0]) > 5:
        raise ValueError("invalid Controller or Caddy port")
    back, front = int(controller), int(fronts[0])
    if not (0 < front <= 65535 and 0 < back <= 65535 and front != back):
        raise ValueError("invalid Controller or Caddy port")
    return hosts[0], back, front


def served_hashes(host, port, trust):
    result = {}
    for name in FILES:
        path = "/" if name == "index.html" else "/" + name
        request = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
        with socket.create_connection(("127.0.0.1", port), timeout=6) as raw:
            with trust.wrap_socket(raw, server_hostname=host) as conn:
                conn.sendall(request.encode("ascii"))
                with http.client.HTTPResponse(conn) as response:
                    response.begin()
                    if response.status != 200:
                        raise RuntimeError(f"panel asset {name} returned HTTP {response.status}")
                    result[name] = response.read(MAX_ASSET_BYTES + 1)
                    if not 0 < len(result[name]) <= MAX_ASSET_BYTES:
                        raise RuntimeError(f"unexpected served size for panel asset {name}")
    return hashes(result)


def exchange(first, second):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    at_fdcwd, rename_exchange = -100, 2
    if rename(at_fdcwd, os.fsencode(first), at_fdcwd, os.fsencode(second), rename_exchange):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def save_receipt(path, checksum):
    with tempfile.NamedTemporaryFile(mode="w", prefix=".panel-release-", dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            json.dump(checksum, stream)
            stream.flush()
            os.fsync(stream.fileno())
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


@contextlib.contextmanager
def prepare(packaged_ui, etc):
    """Verify the old overlay before stopping services. Return its activation callback."""
    if not os.path.lexists(BASE):
        yield None
        return
    service = subprocess.run(["systemctl", "is-active", "--quiet", "wildpanel-ui.service"])
    if service.returncode in (3, 4):
        yield None
        return
    service.check_returncode()
    verify_owned(BASE, stat.S_ISDIR)
    # Also serialize with the standalone RC19 updater.
    descriptor = os.open(BASE / ".rc19-ui-update.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        host, back, front = endpoints(BASE, etc / "controller.json")
        trust = ssl.create_default_context()
        ca = etc / "fleet-ca.crt"
        if ca.is_file():
            verify_owned(ca, stat.S_ISREG)
            trust.load_verify_locations(cafile=str(ca))
        ui, receipt = BASE / "ui", BASE / ".wildcontrol-ui-release"
        # The bundle may be unpacked by the non-root SSH login. Before the
        # exchange, the bytes must match the verified Controller executable.
        contents = read_ui(packaged_ui, installed=False)
        expected = hashes(contents)
        current = hashes(read_ui(ui))
        if served_hashes(host, front, trust) != current:
            raise ValueError("Caddy is serving different panel files than the overlay directory")
        builtin = served_hashes(host, back, trust)
        if os.path.lexists(receipt):
            verify_owned(receipt, stat.S_ISREG)
            last_managed = tuple(json.loads(receipt.read_text()))
        else:
            last_managed = ()
        if current not in (*LEGACY, builtin, expected, last_managed):
            raise ValueError("the custom panel does not match a recognized overlay")

        def activate():
            if served_hashes(host, back, trust) != expected:
                raise RuntimeError("the Controller did not activate the UI from the verified package")
            if hashes(read_ui(ui)) != current:
                raise RuntimeError("the Caddy UI changed during the upgrade")
            if current == expected:
                if served_hashes(host, front, trust) != expected:
                    raise RuntimeError("Caddy did not serve the current release UI")
                save_receipt(receipt, expected)
                return

            backup = Path(tempfile.mkdtemp(prefix="ui.before-upgrade-", dir=BASE))
            exchanged = False
            try:
                for name, data in contents.items():
                    file = backup / name
                    file.write_bytes(data)
                    file.chmod(0o644)
                backup.chmod(0o755)
                exchange(ui, backup)
                exchanged = True
                if served_hashes(host, front, trust) != expected:
                    raise RuntimeError("Caddy did not serve the updated files")
                save_receipt(receipt, expected)
            except BaseException:
                if exchanged:
                    try:
                        exchange(ui, backup)
                    except OSError as error:
                        raise RuntimeError(f"UI rollback failed; previous UI retained at {backup}") from error
                for name in FILES:
                    (backup / name).unlink(missing_ok=True)
                backup.rmdir()
                raise
            print(f"Verified updated panel files through Caddy. Previous UI retained at {backup}.")

        yield activate
