#!/usr/bin/env python3
"""Root-owned coordinated fleet update from verified WildPaqet releases."""

import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request


def load_setup(path):
    spec = importlib.util.spec_from_file_location("update_setup", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


setup = load_setup(pathlib.Path(__file__).with_name("setup-v4.py"))
CONFIG = pathlib.Path("/etc/wildcontrol/enrollment-service.json")
GATE = pathlib.Path("/etc/wildcontrol/fleet-update-active")
STATE = pathlib.Path("/var/lib/wildcontrol-enrollment")
UNIT = "wildcontrol-fleet-update.service"
REPOSITORY = "infowild/WildPaqet-Tunnel"
API = f"https://api.github.com/repos/{REPOSITORY}/releases"
DOWNLOAD = f"https://github.com/{REPOSITORY}/releases/download"
TAG = re.compile(r"core-v4\.(\d{1,5})\.(\d{1,5})(?:-rc\.(\d{1,5}))?")
SHA = re.compile(r"[0-9a-f]{64}")
ACTIVE = {"queued", "downloading", "upgrading"}
ARCHITECTURES = {"linux/amd64": "amd64", "linux/arm64": "arm64"}


def version(tag):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("unsupported release tag")
    minor, patch, rc = match.groups()
    return int(minor), int(patch), rc is None, int(rc or 0)


def installed_tag():
    output = subprocess.check_output(
        [str(pathlib.Path(setup.BIN) / "wildcontrol"), "--version"],
        text=True, timeout=4,
    )
    match = re.fullmatch(r"WildControl (v4\.\d+\.\d+(?:-rc\.\d+)?)(?:\+[^\s]+)?", output.strip())
    if not match:
        raise ValueError("installed release version unavailable")
    tag = "core-" + match.group(1)
    version(tag)
    return tag


def github_json(url):
    request = urllib.request.Request(url, headers={
        "User-Agent": "WildControl-fleet-update",
        "Accept": "application/vnd.github+json",
    })
    with urllib.request.urlopen(request, timeout=8) as response:
        if not response.geturl().startswith("https://api.github.com/"):
            raise ValueError("unexpected release API endpoint")
        raw = response.read((2 << 20) + 1)
    if len(raw) > 2 << 20:
        raise ValueError("release metadata exceeds bounds")
    return json.loads(raw)


def release_assets(release):
    tag = release["tag_name"]
    version(tag)
    if release.get("draft") or not release.get("published_at"):
        raise ValueError("release is not published")
    assets = {}
    for asset in release.get("assets", []):
        name, digest, size = asset.get("name"), asset.get("digest"), asset.get("size")
        if not isinstance(name, str) or name in assets:
            raise ValueError("invalid release assets")
        limit = 4096 if name.endswith(".sha256") else 512 << 20
        if (asset.get("state") == "uploaded" and isinstance(digest, str)
                and digest.startswith("sha256:") and SHA.fullmatch(digest[7:])
                and type(size) is int and 0 < size <= limit):
            assets[name] = (digest[7:], size)
    for arch in ARCHITECTURES.values():
        name = f"wildpaqet-v4-linux-{arch}.tar.gz"
        if name not in assets or name + ".sha256" not in assets:
            raise ValueError("release is missing a verified architecture bundle")
    return assets


def read_state():
    path = STATE / "fleet-update.json"
    if path.is_file():
        return setup.load(path)
    return {"state": "idle", "tag": "", "result": "", "started": 0}


def write_state(state):
    setup.write(STATE / "fleet-update.json", state)


def status():
    job = read_state()
    if job["state"] in ACTIVE and time.time() - job["started"] > 30:
        try:
            result = subprocess.run(
                ["systemctl", "show", "-p", "ActiveState", "--value", UNIT],
                capture_output=True, text=True, timeout=3,
            )
            if result.stdout.strip() in {"inactive", "failed"}:
                # Re-read in case the worker finished while systemctl was queried.
                job = read_state()
                if job["state"] in ACTIVE:
                    job.update(state="failed", result="The update service stopped before completion. Check the fleet and retry.")
                    write_state(job)
                    GATE.unlink(missing_ok=True)
        except (OSError, subprocess.SubprocessError):
            pass
    if job["state"] not in ACTIVE:
        GATE.unlink(missing_ok=True)
    return job


def eligible(tag, current, previous):
    return version(tag) > version(current) or (
        tag == current == previous.get("tag") and previous.get("state") == "failed"
    )


def check():
    current, previous = installed_tag(), status()
    if previous["state"] in ACTIVE:
        raise ValueError("an update is already running")
    candidates = []
    for release in github_json(API + "?per_page=20"):
        try:
            release_assets(release)
            if eligible(release["tag_name"], current, previous):
                candidates.append(release["tag_name"])
        except (KeyError, TypeError, ValueError):
            continue
    latest = max(candidates, key=version) if candidates else ""
    setup.write(STATE / "fleet-update-candidate.json", {"current": current, "tag": latest, "checked": int(time.time())})
    return {"current": current, "latest": latest}


def launch(tag):
    version(tag)
    previous = status()
    if previous["state"] in ACTIVE:
        raise ValueError("an update is already running")
    candidate = setup.load(STATE / "fleet-update-candidate.json")
    current = installed_tag()
    if (candidate["tag"] != tag or candidate["current"] != current or
            time.time() - candidate["checked"] > 1800 or not eligible(tag, current, previous)):
        raise ValueError("check the available release again before upgrading")
    config = setup.load(CONFIG)
    # Check that a CLI installation or upgrade is not already holding the plan.
    with setup.fleet_lock(pathlib.Path(config["plan"])):
        pass
    job = {"state": "queued", "tag": tag, "result": "", "started": int(time.time()),
           "retry": previous.get("state") == "failed" and previous.get("tag") == tag}
    write_state(job)
    # The update must survive restarts of Controller and enrollment services.
    try:
        setup.write(GATE, {"tag": tag, "started": job["started"]})
        subprocess.run(
            ["systemd-run", "--unit=" + UNIT, "--collect", "--property=Type=exec",
             "--property=RuntimeMaxSec=3600", "--property=UMask=0077",
             "--property=LimitCORE=0", "--property=StandardOutput=null",
             "--property=StandardError=null", sys.executable, "-I", "-B",
             str(pathlib.Path(__file__).resolve()), "--apply", tag],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        job.update(state="failed", result="Could not start the fleet update service.")
        write_state(job)
        GATE.unlink(missing_ok=True)
        raise ValueError(job["result"])
    return {"job": job}


def download(tag, name, assets, directory):
    expected, size = assets[name]
    request = urllib.request.Request(f"{DOWNLOAD}/{tag}/{name}", headers={"User-Agent": "WildControl-fleet-update"})
    target = directory / name
    digest, length = hashlib.sha256(), 0
    with urllib.request.urlopen(request, timeout=30) as response, target.open("xb") as file:
        if not response.geturl().startswith("https://"):
            raise ValueError("unexpected release download endpoint")
        for block in iter(lambda: response.read(1 << 20), b""):
            length += len(block)
            if length > size:
                raise ValueError("release asset exceeds expected size")
            digest.update(block)
            file.write(block)
    if length != size or digest.hexdigest() != expected:
        raise ValueError("release asset checksum mismatch")
    return target


def apply(tag):
    job = read_state()
    if job["state"] != "queued" or job["tag"] != tag:
        return 2
    phase = "release verification"
    try:
        current = installed_tag()
        if version(tag) < version(current) or (tag == current and not job.get("retry")):
            raise ValueError("release downgrade or duplicate update rejected")
        config = setup.load(CONFIG)
        plan = pathlib.Path(config["plan"])
        with setup.fleet_lock(plan):
            release = github_json(API + "/tags/" + tag)
            if release["tag_name"] != tag:
                raise ValueError("release tag mismatch")
            assets = release_assets(release)
            cfg, _ = setup.api_client(plan)
            architectures = sorted(set(setup.ssh_architectures(cfg["hosts"]).values()))
            if not architectures or not set(architectures) <= ARCHITECTURES.keys():
                raise ValueError("unsupported fleet architecture")
            phase = "download and checksum verification"
            job.update(state="downloading")
            write_state(job)
            with tempfile.TemporaryDirectory(dir=STATE, prefix="fleet-release-") as directory:
                directory = pathlib.Path(directory)
                archives = []
                for arch in architectures:
                    name = f"wildpaqet-v4-linux-{ARCHITECTURES[arch]}.tar.gz"
                    archive = download(tag, name, assets, directory)
                    download(tag, name + ".sha256", assets, directory)
                    if setup.archive_metadata(archive) != (arch, assets[name][0]):
                        raise ValueError("invalid deployment archive")
                    archives.append(archive)
                # Use the verified target release's coordinator, as the CLI does.
                with tarfile.open(archives[0], "r:gz") as tar:
                    member = tar.getmember("wildpaqet-v4/scripts/setup-v4.py")
                    if not member.isfile() or member.size > 2 << 20:
                        raise ValueError("invalid release coordinator")
                    coordinator = directory / "setup-v4.py"
                    coordinator.write_bytes(tar.extractfile(member).read())
                target_setup = load_setup(coordinator)
                phase = "fleet upgrade and route verification"
                job.update(state="upgrading")
                write_state(job)
                target_setup.upgrade_fleet(plan, archives)
        job.update(state="succeeded", result="All fleet upgrades completed and previously ready routes verified.")
        write_state(job)
        return 0
    except Exception:
        job.update(state="failed", result=f"Update failed during {phase}. Review the fleet and retry the same release.")
        write_state(job)
        return 1
    finally:
        GATE.unlink(missing_ok=True)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 3 or sys.argv[1] != "--apply":
        sys.exit(2)
    sys.exit(apply(sys.argv[2]))
