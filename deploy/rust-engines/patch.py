#!/usr/bin/env python3
"""Apply the audited dependency patches to the pinned upstream Rust sources."""

import pathlib
import subprocess
import sys


COMMITS = {
    "hopguard": "4e83f72aded555f636cfddb9efea8d167938669b",
    "rakhsh": "c65495ab3ef363a7ff3aa58a39dabb82b86fc0fc",
    "shabdiz": "c4438844fa6bd6ea96474292b14518a0e14633aa",
}


def replace(path, old, new):
    source = path.read_text()
    if source.count(old) != 1:
        raise ValueError(f"unexpected upstream content in {path.name}: {old}")
    path.write_text(source.replace(old, new))


def main(root):
    for engine, expected in COMMITS.items():
        actual = subprocess.check_output(["git", "-C", str(root / engine), "rev-parse", "HEAD"], text=True).strip()
        if actual != expected:
            raise ValueError(f"unexpected {engine} source commit")
    guard = root / "hopguard/Cargo.toml"
    # Ratatui 0.30 resolves lru 0.18, whose fixed releases address both
    # RUSTSEC-2026-0002 and RUSTSEC-2026-0253.
    replace(guard, 'version = "1.0.0"', 'version = "1.0.0+wild.1"')
    replace(guard, 'ratatui = "0.29"', 'ratatui = "=0.30.2"')
    replace(guard, 'crossterm = "0.28"', 'crossterm = "=0.29.0"')

    speed = root / "rakhsh/Cargo.toml"
    replace(speed, 'version = "0.2.0"', 'version = "0.2.0+wild.1"')
    # Snow 0.10.3 includes the handshake fix and curve25519-dalek 5.1.
    for manifest in (speed, root / "shabdiz/Cargo.toml"):
        replace(manifest, 'snow = { version = "=0.10.0"', 'snow = { version = "=0.10.3"')
    for manifest in (speed, root / "rakhsh/control/Cargo.toml"):
        replace(manifest, 'serde_json = "=1.0.154"', 'serde_json = "=1.0.157"')


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]).resolve())
