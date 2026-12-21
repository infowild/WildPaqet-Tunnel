#!/usr/bin/env python3
"""Check the exact Rust release lockfiles against the OSV advisory database."""

import json
import pathlib
import sys
import time
import tomllib
import urllib.error
import urllib.request


# These advisories report abandoned maintenance. Treat every other advisory,
# including new ones, as a failing check.
MAINTENANCE_ADVISORIES = {
    "RUSTSEC-2024-0436",  # paste
    "RUSTSEC-2026-0543",  # chrono
    "RUSTSEC-2026-0441",  # pin-utils
    "RUSTSEC-2026-0173",  # proc-macro-error2
}


def scan(path):
    lock = tomllib.loads(path.read_text())
    packages = sorted({
        (package["name"], package["version"])
        for package in lock["package"]
        if package.get("source", "").startswith("registry+")
    })
    commits = sorted({
        package["source"].rsplit("#", 1)[-1]
        for package in lock["package"]
        if package.get("source", "").startswith("git+")
    })
    queries = [
        {"package": {"name": name, "ecosystem": "crates.io"}, "version": version}
        for name, version in packages
    ] + [{"commit": commit} for commit in commits]
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode(),
        headers={"Content-Type": "application/json"},
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                results = json.load(response)["results"]
            break
        except (OSError, urllib.error.URLError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)
    if len(results) != len(queries) or any(row.get("next_page_token") for row in results):
        raise RuntimeError("incomplete OSV advisory results")
    vulnerabilities = 0
    labels = packages + [("Git dependency", commit) for commit in commits]
    for (name, version), result in zip(labels, results):
        for advisory in result.get("vulns", []):
            identifier = advisory["id"]
            maintenance = identifier in MAINTENANCE_ADVISORIES
            print(f"{path.name}: {name} {version}: {identifier} ({'maintenance' if maintenance else 'vulnerability'})")
            vulnerabilities += not maintenance
    print(f"{path.name}: {len(packages)} registry packages, {len(commits)} Git commits, {vulnerabilities} vulnerability advisories")
    return vulnerabilities


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: audit.py CARGO_LOCK [CARGO_LOCK ...]")
    sys.exit(1 if sum(scan(pathlib.Path(arg)) for arg in sys.argv[1:]) else 0)
