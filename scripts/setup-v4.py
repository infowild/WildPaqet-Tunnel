#!/usr/bin/env python3
"""Plan and deploy a WildControl fleet using explicit, trusted SSH hosts."""

import argparse
import filecmp
import hashlib
import ipaddress
import json
import os
import pathlib
import platform
import re
import secrets
import shlex
import shutil
import ssl
import subprocess
import sys
import tempfile
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
ETC = pathlib.Path("/etc/wildcontrol")
BIN = "/usr/local/libexec/wildpaqet"
ENGINES = ("wildpaqet", "wildguard", "wildspeed", "wildback")
RUNTIME_PACKAGES = (
    "python3",
    "ca-certificates",
    "openssl",
    "libpcap0.8",
    "coreutils",
    "util-linux",
    "passwd",
    "iproute2",
    "iptables",
    "tar",
    "gzip",
)


def run(*args, capture=False, env=None, quiet=False):
    result = subprocess.run(
        list(map(str, args)),
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if quiet else None,
        env=env,
    )
    return result.stdout.strip() if capture else None


def require_commands(*commands):
    missing = [command for command in commands if not shutil.which(command)]
    if missing:
        raise RuntimeError("missing required commands: " + ", ".join(missing))


def load(path):
    return json.loads(pathlib.Path(path).read_text())


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")
    path.chmod(0o600)


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        raise ValueError("invalid identity")
    return value


def host(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", value
    ):
        raise ValueError("use an IPv4 address or DNS hostname")
    return value


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("invalid port")
    return value


def endpoint(value):
    address, sep, number = value.rpartition(":")
    if not sep or not address or not number.isdigit():
        raise ValueError("invalid endpoint")
    host(address)
    return address, port(int(number))


def validate_topology(hosts, tunnels, groups, routes, cp, pp):
    used = {name: [] for name in hosts}
    by_tunnel = {t["id"]: t for t in tunnels}

    def reserve(name, value, protocol):
        address, number = endpoint(value)
        if not ipaddress.ip_address(address).version == 4:
            raise ValueError("automatic bind addresses must be IPv4")
        networks = ("tcp", "udp") if protocol == "both" else (protocol,)
        for network in networks:
            if network not in ("tcp", "udp"):
                raise ValueError("invalid protocol")
            if any(
                n == network
                and p == number
                and (a == address or a == "0.0.0.0" or address == "0.0.0.0")
                for a, p, n in used[name]
            ):
                raise ValueError(f"conflicting {network} listener on {name}:{number}")
            used[name].append((address, number, network))

    for name, node in hosts.items():
        if "controller" in node["roles"]:
            reserve(name, f"0.0.0.0:{cp}", "tcp")
        if "probe" in node["roles"]:
            reserve(name, f"127.0.0.1:{pp}", "tcp")
        if "lb" in node["roles"]:
            reserve(name, f"0.0.0.0:{node.get('panel_port', 443)}", "tcp")
        if node.get("vrrp") or any(
            m["node"] == name for g in groups for m in g["members"]
        ):
            reserve(name, "127.0.0.1:26000", "tcp")
    for t in tunnels:
        if type(t.get("pool")) is not int or not 1 <= t["pool"] <= (
            16 if t["engine"] == "wildguard" else 256
        ):
            raise ValueError("invalid tunnel pool")
        endpoint(t["target"])
        endpoint(t["probe_target"])
        if t["protocol"] not in ("tcp", "udp", "both"):
            raise ValueError("invalid tunnel protocol")
        if t.get("entry_config") or t.get("exit_config"):
            if not t.get("entry_config") or not t.get("exit_config"):
                raise ValueError("advanced tunnel requires both native configs")
            continue
        if (
            endpoint(t["entry_forward"])[0] != "127.0.0.1"
            or endpoint(t["probe_forward"])[0] != "127.0.0.1"
        ):
            raise ValueError("automatic tunnel forwards must use IPv4 loopback")
        reserve(t["entry"], t["entry_forward"], t["protocol"])
        reserve(
            t["entry"],
            t["probe_forward"],
            "both" if t["engine"] == "wildback" and t["protocol"] == "both" else "tcp",
        )
        if t["engine"] == "wildback":
            if t["carrier"] not in (
                "tcp",
                "tcpmux",
                "ws",
                "wsmux",
                "wss",
                "wssmux",
            ) or (
                t["protocol"] != "tcp"
                and not (t["protocol"] == "both" and t["carrier"] == "tcp")
            ):
                raise ValueError("unsupported WildBack carrier/protocol")
            reserve(t["entry"], f"{t['entry_bind']}:{t['tunnel_port']}", "tcp")
        else:
            network = (
                "udp"
                if t["engine"] == "wildspeed"
                and t["carrier"] in ("quic", "quicv2", "kcp")
                else "tcp"
            )
            reserve(t["exit"], f"{t['exit_bind']}:{t['tunnel_port']}", network)
        if t["engine"] == "wildguard":
            reserve(t["entry"], t["entry_metrics"], "tcp")
            reserve(t["exit"], t["exit_metrics"], "tcp")
    route_ids = set()
    group_ids = set()

    def check_route(spec, node):
        identifier = identity(spec["id"])
        protocol = spec.get("protocol", "tcp")
        if (
            node not in hosts
            or "agent" not in hosts[node]["roles"]
            or (node, identifier) in route_ids
        ):
            raise ValueError("invalid or duplicate route")
        route_ids.add((node, identifier))
        reserve(node, spec["listen"], protocol)
        candidates = spec["candidates"]
        ids = [c["instance"] for c in candidates]
        if not 2 <= len(ids) <= 8 or len(ids) != len(set(ids)):
            raise ValueError("route requires two to eight distinct candidates")
        for identifier in ids:
            t = by_tunnel.get(identifier)
            if not t or t["entry"] != node or t["protocol"] not in (protocol, "both"):
                raise ValueError("incompatible route candidate")

    for route in routes:
        check_route(route, route["node"])
    for group in groups:
        identifier = group["id"]
        if identifier in group_ids or endpoint(group["listen"])[0] != "0.0.0.0":
            raise ValueError(
                "entry groups require unique IDs and wildcard IPv4 listeners"
            )
        group_ids.add(identifier)
        members = [m["node"] for m in group["members"]]
        if not 2 <= len(members) <= 8 or len(members) != len(set(members)):
            raise ValueError("invalid entry members")
        vrrp = []
        for member in group["members"]:
            node = member["node"]
            check_route(dict(group, candidates=member["candidates"]), node)
            specs = [
                v for v in hosts[node].get("vrrp", []) if v["route_id"] == identifier
            ]
            if len(specs) > 1:
                raise ValueError("duplicate VRRP group on entry")
            if specs:
                vrrp.append(specs[0])
        if vrrp:
            if len(vrrp) != len(members):
                raise ValueError("VRRP must be configured on every entry group member")
            vip = ipaddress.IPv4Interface(vrrp[0]["virtual_ip"])
            sources = {v["source_ip"] for v in vrrp}
            if len(sources) != len(vrrp) or len({v["priority"] for v in vrrp}) != len(
                vrrp
            ):
                raise ValueError("VRRP sources and priorities must be distinct")
            for spec in vrrp:
                if (
                    ipaddress.IPv4Interface(spec["virtual_ip"]) != vip
                    or spec["router_id"] != vrrp[0]["router_id"]
                    or set(spec["peers"]) != sources - {spec["source_ip"]}
                    or ipaddress.IPv4Address(spec["source_ip"]) not in vip.network
                ):
                    raise ValueError("inconsistent VRRP peers, subnet or router ID")
    for name, node in hosts.items():
        if any(
            (name, v["route_id"]) not in route_ids or v["route_id"] not in group_ids
            for v in node.get("vrrp", [])
        ):
            raise ValueError("VRRP requires a declared entry group")


def cert(directory, role, address, ca, extra=()):
    key, crt, csr = (directory / f"{role}.{ext}" for ext in ("key", "crt", "csr"))
    try:
        ipaddress.IPv4Address(address)
        san = f"IP:{address}"
    except ValueError:
        san = f"DNS:{host(address)}"
    ext = directory / f"{role}.ext"
    names = ["IP:127.0.0.1", "DNS:localhost", san]
    for name in extra:
        try:
            names.append("IP:" + str(ipaddress.IPv4Address(name)))
        except ValueError:
            names.append("DNS:" + host(name))
    ext.write_text(
        f"subjectAltName={','.join(dict.fromkeys(names))}\nextendedKeyUsage=serverAuth\n"
    )
    run(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-subj",
        f"/CN={address}",
        "-keyout",
        key,
        "-out",
        csr,
        capture=True,
        quiet=True,
    )
    run(
        "openssl",
        "x509",
        "-req",
        "-sha256",
        "-days",
        "365",
        "-in",
        csr,
        "-CA",
        ca / "ca.crt",
        "-CAkey",
        ca / "ca.key",
        "-CAserial",
        ca / "ca.srl",
        "-CAcreateserial",
        "-extfile",
        ext,
        "-out",
        crt,
        capture=True,
        quiet=True,
    )
    csr.unlink()
    ext.unlink()
    key.chmod(0o600)


def prepare(inventory_path, output):
    require_commands("openssl")
    inventory = load(inventory_path)
    inventory_hash = hashlib.sha256(
        json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    cluster = identity(inventory["cluster"])
    hosts = inventory["hosts"]
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("hosts are required")
    by_id = {}
    ssh_targets = set()
    for node in hosts:
        name = identity(node["id"])
        host(node["address"])
        if "tunnel_host" in node:
            host(node["tunnel_host"])
        if (
            name in by_id
            or node["ssh"] in ssh_targets
            or not re.fullmatch(
                r"(?:[A-Za-z_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*", node["ssh"]
            )
        ):
            raise ValueError("duplicate host or unsafe SSH target")
        ssh_targets.add(node["ssh"])
        roles = node["roles"]
        if (
            not roles
            or len(set(roles)) != len(roles)
            or not set(roles) <= {"controller", "agent", "probe", "lb"}
        ):
            raise ValueError("invalid host roles")
        if node.get("vrrp") and "agent" not in roles:
            raise ValueError("VRRP requires an Agent")
        if "lb" in roles:
            host(node["panel_host"])
            port(node.get("panel_port", 443))
        by_id[name] = node
    controllers = [n for n in hosts if "controller" in n["roles"]]
    if (
        not controllers
        or len(controllers) > 8
        or (len(controllers) > 1 and not inventory.get("database"))
    ):
        raise ValueError(
            "redundant controllers require a provisioned HA PostgreSQL database"
        )
    cp, pp = (
        port(inventory.get("controller_port", 8443)),
        port(inventory.get("probe_port", 25100)),
    )
    database = inventory.get("database")
    if database:
        database = dict(database)
        url = urllib.parse.urlsplit(database["dsn"])
        query = dict(urllib.parse.parse_qsl(url.query))
        if (
            url.scheme not in ("postgres", "postgresql")
            or not url.hostname
            or not url.username
            or query.get("sslmode") != "verify-full"
            or query.get("target_session_attrs") != "read-write"
            or not database.get("ca_file")
        ):
            raise ValueError(
                "HA database requires verified TLS, read-write selection and a CA file"
            )
        ca_file = pathlib.Path(database.pop("ca_file")).resolve()
        if not ca_file.is_file():
            raise ValueError("database CA file unavailable")
        query["sslrootcert"] = str(ETC / "database-ca.crt")
        database["dsn"] = urllib.parse.urlunsplit(
            url._replace(query=urllib.parse.urlencode(query))
        )
        database["cluster"] = cluster
    urls = [f"https://{n['address']}:{cp}" for n in controllers]
    admin = secrets.token_hex(32)
    nodes = {n["id"]: secrets.token_hex(32) for n in hosts if "agent" in n["roles"]}
    probes = {n["id"]: secrets.token_hex(32) for n in hosts if "probe" in n["roles"]}
    tunnels = []
    seen = set()
    for request in inventory.get("tunnels", []):
        t = dict(request)
        tid = identity(t["id"])
        if (
            tid in seen
            or t["entry"] not in nodes
            or t["exit"] not in nodes
            or t["exit"] not in probes
            or t["engine"] not in ENGINES
            or t["entry"] == t["exit"]
        ):
            raise ValueError("invalid tunnel nodes, engine or duplicate ID")
        seen.add(tid)
        port(t["tunnel_port"])
        t.setdefault(
            "exit_host",
            by_id[t["exit"]].get("tunnel_host", by_id[t["exit"]]["address"]),
        )
        t.setdefault("exit_bind", "0.0.0.0")
        t.setdefault(
            "entry_host",
            by_id[t["entry"]].get("tunnel_host", by_id[t["entry"]]["address"]),
        )
        t.setdefault("entry_bind", "0.0.0.0")
        t.setdefault("probe_target", f"127.0.0.1:{pp}")
        t.setdefault("probe_url", "https://" + t["probe_forward"])
        t["probe_token"] = probes[t["exit"]]
        if t["engine"] in ("wildpaqet", "wildback"):
            t.setdefault("certificate", str(ETC / "engine.crt"))
            t.setdefault("key_file", str(ETC / "engine.key"))
            t.setdefault("server_name", t["exit_host"])
            t.setdefault("ca_file", str(ETC / "fleet-ca.crt"))
        tunnels.append(t)
    groups = inventory.get("entry_groups", [])
    routes = inventory.get("routes", [])
    for group in groups:
        identity(group["id"])
        members = group["members"]
        if len(members) < 2 or len({m["node"] for m in members}) != len(members):
            raise ValueError("entry group requires distinct members")
        for member in members:
            if (
                member["node"] not in nodes
                or len(member["candidates"]) < 2
                or any(
                    c["instance"] not in seen
                    or next(t for t in tunnels if t["id"] == c["instance"])["entry"]
                    != member["node"]
                    for c in member["candidates"]
                )
            ):
                raise ValueError("invalid group candidates")
    validate_topology(by_id, tunnels, groups, routes, cp, pp)
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    ca = output / "ca"
    ca.mkdir(mode=0o700)
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-days",
        "3650",
        "-sha256",
        "-subj",
        f"/CN=WildControl-{cluster}",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        ca / "ca.key",
        "-out",
        ca / "ca.crt",
        capture=True,
        quiet=True,
    )
    for node in hosts:
        name, roles = node["id"], node["roles"]
        directory = output / name
        directory.mkdir(mode=0o700)
        shutil.copyfile(ca / "ca.crt", directory / "fleet-ca.crt")
        profile = {
            "id": name,
            "cluster": cluster,
            "roles": roles,
            "vrrp": node.get("vrrp", []),
            "controller_url": f"https://{node['address']}:{cp}",
        }
        if "controller" in roles:
            cert(
                directory,
                "controller",
                node["address"],
                ca,
                [name + ".wildcontrol.internal"],
            )
            cfg = {
                "listen": f"0.0.0.0:{cp}",
                "certificate": str(ETC / "controller.crt"),
                "key": str(ETC / "controller.key"),
                "admin_token": admin,
                "nodes": nodes,
            }
            if database:
                cfg["database"] = database
                shutil.copyfile(ca_file, directory / "database-ca.crt")
            else:
                cfg["state_file"] = "/var/lib/wildcontrol-controller/state.json"
            write(directory / "controller.json", cfg)
        if "agent" in roles:
            cert(
                directory,
                "engine",
                node["address"],
                ca,
                [node.get("tunnel_host", node["address"])],
            )
            cfg = {
                "id": name,
                "token": nodes[name],
                "managed_root": "/var/lib/wildcontrol-agent/instances",
                "engine_binaries": {e: f"{BIN}/{e}" for e in ENGINES},
                "instances": [],
                "sync_interval_seconds": 5,
            }
            if database:
                cfg.update(controllers=urls, controller_cluster=cluster)
            else:
                cfg["controller"] = urls[0]
            if profile["vrrp"] or any(
                m["node"] == name for g in groups for m in g["members"]
            ):
                cfg["health_listen"] = "127.0.0.1:26000"
            if profile["vrrp"]:
                cfg["entry_vips"] = {
                    identity(v["route_id"]): str(
                        ipaddress.IPv4Interface(v["virtual_ip"]).ip
                    )
                    for v in profile["vrrp"]
                }
                for v in profile["vrrp"]:
                    v["health_address"] = cfg["health_listen"]
            write(directory / "agent.json", cfg)
        if "probe" in roles:
            cert(directory, "probe", node["address"], ca)
            write(
                directory / "probe-server.json",
                {
                    "listen": f"127.0.0.1:{pp}",
                    "certificate": str(ETC / "probe.crt"),
                    "key": str(ETC / "probe.key"),
                    "token": probes[name],
                },
            )
        if "lb" in roles:
            cert(directory, "panel", node["panel_host"], ca, [node["address"]])
            profile["panel_url"] = (
                f"https://{node['panel_host']}:{node.get('panel_port', 443)}"
            )
            config = [
                "global",
                "    user haproxy",
                "    group haproxy",
                "    ssl-default-bind-options ssl-min-ver TLSv1.2",
                "    ssl-default-server-options ssl-min-ver TLSv1.2",
                "defaults",
                "    mode http",
                "    timeout connect 4s",
                "    timeout client 30s",
                "    timeout server 20s",
                "frontend panel",
                f"    bind 0.0.0.0:{node.get('panel_port', 443)} ssl crt {ETC}/panel.pem",
                "    default_backend controllers",
                "backend controllers",
                "    balance roundrobin",
                "    option httpchk GET /healthz",
                "    http-check expect status 204",
            ]
            for controller in controllers:
                cname = controller["id"] + ".wildcontrol.internal"
                config.append(
                    f"    server {controller['id']} {controller['address']}:{cp} check ssl verify required ca-file {ETC}/fleet-ca.crt verifyhost {cname} sni str({cname}) check-sni {cname}"
                )
            (directory / "haproxy.cfg").write_text("\n".join(config) + "\n")
        write(directory / "profile.json", profile)
    fleet = {
        "cluster": cluster,
        "inventory_hash": inventory_hash,
        "hosts": [{"id": n["id"], "ssh": n["ssh"], "roles": n["roles"]} for n in hosts],
        "controllers": urls,
        "admin_token": admin,
        "tunnels": tunnels,
        "entry_groups": groups,
        "routes": routes,
    }
    if database:
        fleet["database_user"] = urllib.parse.unquote(url.username or "")
    write(output / "fleet.json", fleet)
    print(f"Private reusable deployment plan: {output}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def fetch(url, ca, token=None, payload=None):
    headers = {"Authorization": "Bearer " + token} if token else {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers=headers,
    )
    context = ssl.create_default_context(cafile=str(ca))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        NoRedirect(),
    )
    with opener.open(req, timeout=15) as response:
        data = response.read()
        return json.loads(data) if data else None


def wait_for(check, description, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except urllib.error.HTTPError as exc:
            if exc.code < 500 and exc.code != 429:
                raise
        except urllib.error.URLError:
            pass
        time.sleep(2)
    raise RuntimeError(f"timed out waiting for {description}")


def assert_identical(source, destination):
    if (
        not source.is_file()
        or source.is_symlink()
        or destination.is_symlink()
        or (destination.exists() and source.read_bytes() != destination.read_bytes())
    ):
        raise RuntimeError(
            f"existing configuration differs: {destination}; use original plan or a planned migration"
        )


def install_identical(source, destination, group="root", mode="0640"):
    assert_identical(source, destination)
    run("install", "-o", "root", "-g", group, "-m", mode, source, destination)


def assert_running_release():
    # Replacing a running fleet's executables would mix management versions.
    if not any(
        subprocess.run(
            ["systemctl", "is-active", "--quiet", "wildcontrol-" + role]
        ).returncode
        == 0
        for role in ("controller", "agent", "probe")
    ):
        return
    installed = pathlib.Path(BIN)
    for binary in ("wildcontrol", *ENGINES):
        existing = installed / binary
        staged = ROOT / "bin" / binary
        if not existing.is_file() or not filecmp.cmp(existing, staged, shallow=False):
            raise RuntimeError(
                "active WildControl release differs; use a planned upgrade"
            )


def apply(directory, dependencies):
    if os.geteuid() != 0:
        raise ValueError("apply requires root")
    profile = load(directory / "profile.json")
    cluster = identity(profile["cluster"])
    roles = profile["roles"]
    if not roles or not set(roles) <= {"controller", "agent", "probe", "lb"}:
        raise ValueError("invalid profile roles")
    require_commands("systemctl")
    expected = "linux/" + {"x86_64": "amd64", "aarch64": "arm64"}.get(
        platform.machine(), "unsupported"
    )
    if (ROOT / "bin/PLATFORM.txt").read_text().strip() != expected:
        raise ValueError("archive architecture does not match host")
    if any(role != "lb" for role in roles):
        assert_running_release()
    assert_identical(directory / "fleet-ca.crt", ETC / "fleet-ca.crt")
    for role in roles:
        if role == "lb":
            continue
        name = "probe-server.json" if role == "probe" else role + ".json"
        assert_identical(directory / name, ETC / name)
        keyrole = "engine" if role == "agent" else role
        for ext in ("crt", "key"):
            assert_identical(directory / f"{keyrole}.{ext}", ETC / f"{keyrole}.{ext}")
    stock_services = []
    for binary, needed in [
        ("keepalived", bool(profile.get("vrrp"))),
        ("haproxy", "lb" in roles),
    ]:
        if needed:
            if (
                subprocess.run(["systemctl", "is-active", "--quiet", binary]).returncode
                == 0
            ):
                raise RuntimeError(
                    f"existing {binary} service conflicts; migrate it explicitly"
                )
            if not shutil.which(binary):
                stock_services.append(binary)
    if dependencies:
        require_commands("apt-get")
        packages = list(RUNTIME_PACKAGES)
        if profile.get("vrrp"):
            packages.append("keepalived")
        if "lb" in roles:
            packages.append("haproxy")
        run("apt-get", "update")
        run(
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            *packages,
            env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"),
        )
        for service in stock_services:
            # The package may have activated a stock unit during installation.
            run("systemctl", "disable", "--now", service)
    require_commands(
        "bash",
        "install",
        "getent",
        "useradd",
        "runuser",
        "flock",
        "sha256sum",
        "stat",
        "grep",
    )
    if profile.get("vrrp"):
        require_commands("keepalived", "ip")
    if "lb" in roles:
        require_commands("haproxy")
    if (
        "agent" in roles
        and not pathlib.Path("/etc/ssl/certs/ca-certificates.crt").is_file()
    ):
        raise RuntimeError(
            "system CA bundle missing; install ca-certificates or use --dependencies"
        )
    installer = ROOT / "scripts/install-v4-service.sh"
    for role in roles:
        if role != "lb":
            run("bash", installer, "--prepare", role)
    ETC.mkdir(mode=0o755, exist_ok=True)
    install_identical(directory / "fleet-ca.crt", ETC / "fleet-ca.crt", mode="0644")
    # Scope the fleet CA to the Agent and its native children, preserving the
    # OS roots without changing trust for unrelated services on the host.
    if "agent" in roles:
        with tempfile.TemporaryDirectory() as tmp:
            trust = pathlib.Path(tmp) / "trust.pem"
            trust.write_bytes(
                pathlib.Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()
                + b"\n"
                + (directory / "fleet-ca.crt").read_bytes()
            )
            if (ETC / "fleet-trust.pem").is_symlink():
                raise RuntimeError("invalid fleet trust path")
            run(
                "install",
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                "0644",
                trust,
                ETC / "fleet-trust.pem",
            )
            drop = pathlib.Path("/etc/systemd/system/wildcontrol-agent.service.d")
            drop.mkdir(mode=0o755, parents=True, exist_ok=True)
            f = pathlib.Path(tmp) / "trust.conf"
            f.write_text(
                f"[Service]\nEnvironment=SSL_CERT_FILE={ETC}/fleet-trust.pem\n"
            )
            install_identical(f, drop / "fleet-trust.conf", mode="0644")
    for role in roles:
        if role == "lb":
            continue
        name = "probe-server.json" if role == "probe" else role + ".json"
        group = "wildcontrol-" + role
        install_identical(directory / name, ETC / name, group)
        keyrole = "engine" if role == "agent" else role
        for ext in ["crt", "key"]:
            install_identical(
                directory / f"{keyrole}.{ext}", ETC / f"{keyrole}.{ext}", group
            )
        if role == "controller" and (directory / "database-ca.crt").exists():
            install_identical(
                directory / "database-ca.crt", ETC / "database-ca.crt", group
            )
        run("bash", installer, role, ROOT / "bin")
        run("systemctl", "enable", "--now", group)
        run("systemctl", "is-active", "--quiet", group)
        if role == "controller":
            wait_for(
                lambda: fetch(
                    profile["controller_url"] + "/healthz", ETC / "fleet-ca.crt"
                )
                is None,
                "controller readiness",
            )
        if role == "probe":
            cfg = load(ETC / name)
            context = ssl.create_default_context(cafile=str(ETC / "fleet-ca.crt"))
            sample = secrets.token_bytes(1024)

            def probe_ready():
                request = urllib.request.Request(
                    "https://" + cfg["listen"] + "/echo",
                    data=sample,
                    headers={"Authorization": "Bearer " + cfg["token"]},
                )
                with urllib.request.urlopen(
                    request, context=context, timeout=5
                ) as response:
                    return response.read() == sample

            wait_for(probe_ready, "authenticated probe service", 30)
    if profile.get("vrrp"):
        sections = []
        with tempfile.TemporaryDirectory() as tmp:
            for n, spec in enumerate(profile["vrrp"]):
                p = pathlib.Path(tmp) / f"{n}.json"
                write(p, spec)
                rendered = run(
                    f"{BIN}/wildcontrol", "vrrp-config", "-config", p, capture=True
                )
                sections.append(rendered if n == 0 else rendered.split("}\n", 1)[1])
            p = pathlib.Path(tmp) / "keepalived.conf"
            p.write_text("\n".join(sections) + "\n")
            run("keepalived", "-t", "-f", p)
            install_identical(p, ETC / "keepalived.conf", mode="0600")
        if (
            subprocess.run(
                ["systemctl", "is-active", "--quiet", "keepalived"]
            ).returncode
            == 0
        ):
            raise RuntimeError(
                "existing keepalived service conflicts; migrate it explicitly"
            )
        run(
            "install",
            "-m",
            "0644",
            ROOT / "deploy/systemd/wildcontrol-vrrp.service",
            "/etc/systemd/system/wildcontrol-vrrp.service",
        )
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "wildcontrol-vrrp")
        run("systemctl", "is-active", "--quiet", "wildcontrol-vrrp")
    if "lb" in roles:
        if (
            subprocess.run(["systemctl", "is-active", "--quiet", "haproxy"]).returncode
            == 0
        ):
            raise RuntimeError(
                "existing HAProxy service conflicts; migrate it explicitly"
            )
        with tempfile.TemporaryDirectory() as tmp:
            pem = pathlib.Path(tmp) / "panel.pem"
            pem.write_bytes(
                (directory / "panel.crt").read_bytes()
                + (directory / "panel.key").read_bytes()
            )
            install_identical(pem, ETC / "panel.pem", mode="0600")
        install_identical(directory / "haproxy.cfg", ETC / "haproxy.cfg", mode="0600")
        run("haproxy", "-c", "-f", ETC / "haproxy.cfg")
        run(
            "install",
            "-m",
            "0644",
            ROOT / "deploy/systemd/wildcontrol-lb.service",
            "/etc/systemd/system/wildcontrol-lb.service",
        )
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "wildcontrol-lb")
        run("systemctl", "is-active", "--quiet", "wildcontrol-lb")
        wait_for(
            lambda: fetch(profile["panel_url"] + "/healthz", ETC / "fleet-ca.crt")
            is None,
            "HA panel load balancer",
        )
    print(f"Installed and checked {profile['id']}")


def api_client(plan):
    cfg = load(plan / "fleet.json")
    ca = plan / "ca/ca.crt"

    def api(path, payload=None):
        # Mutations may have committed after a lost response. Only use the
        # first healthy replica for each operation and reconcile before retrying.
        for url in cfg["controllers"]:
            try:
                fetch(url + "/healthz", ca)
            except urllib.error.URLError:
                continue
            return fetch(url + path, ca, cfg["admin_token"], payload)
        raise urllib.error.URLError("no ready controller")

    return cfg, api


def provision(plan, mutate=True):
    cfg, api = api_client(plan)
    expected = {n["id"] for n in cfg["hosts"] if "agent" in n["roles"]}
    wait_for(
        lambda: expected <= {n["id"] for n in api("/v1/nodes") if n["online"]},
        "all agent heartbeats",
    )
    for request in cfg["tunnels"]:
        identifier = request["id"]
        existing = next((t for t in api("/v1/tunnels") if t["id"] == identifier), None)
        if existing is None:
            if not mutate:
                raise RuntimeError(f"missing tunnel: {identifier}")
            api("/v1/tunnels", request)
        elif any(
            existing.get("settings", {}).get(k) != v
            for k, v in request.items()
            if k not in {"probe_token", "entry_config", "exit_config"}
        ):
            raise RuntimeError(f"existing tunnel differs: {identifier}")

        def tunnel_ready():
            t = next(t for t in api("/v1/tunnels") if t["id"] == identifier)
            if t["state"] in ("failed", "unmanaged", "stopped", "removed"):
                raise RuntimeError(f"tunnel {identifier} {t['state']}")
            return t["state"] == "active"

        wait_for(tunnel_ready, f"verified tunnel {identifier}", 240)
    for route in cfg["routes"]:
        existing = next(
            (
                r
                for n in api("/v1/nodes")
                if n["id"] == route["node"]
                for r in n.get("routes", [])
                if r["id"] == route["id"]
            ),
            None,
        )
        if existing is None:
            if not mutate:
                raise RuntimeError(f"missing route: {route['id']}")
            pending = any(
                j["node"] == route["node"]
                and j["instance"] == route["id"]
                and j["action"] == "route"
                and j["state"] == "pending"
                for j in api("/v1/jobs")
            )
            if not pending:
                api("/v1/routes", route)
        elif existing.get("spec", {}).get("listen") != route["listen"] or not {
            c["instance"] for c in route["candidates"]
        } <= {c["instance"] for c in existing.get("spec", {}).get("candidates", [])}:
            raise RuntimeError(f"existing route differs: {route['id']}")
        wait_for(
            lambda: any(
                r["id"] == route["id"] and r.get("ready")
                for n in api("/v1/nodes")
                if n["id"] == route["node"]
                for r in n.get("routes", [])
            ),
            f"route {route['id']}",
        )
    for group in cfg["entry_groups"]:
        existing = next(
            (g for g in api("/v1/entry-groups") if g["id"] == group["id"]), None
        )
        if existing is None:
            if not mutate:
                raise RuntimeError(f"missing entry group: {group['id']}")
            api("/v1/entry-groups", group)
        elif (
            set(existing["members"]) != {m["node"] for m in group["members"]}
            or existing["listen"] != group["listen"]
            or existing["protocol"] != group.get("protocol", "tcp")
        ):
            raise RuntimeError("entry group differs from plan")

        def ready():
            g = next(g for g in api("/v1/entry-groups") if g["id"] == group["id"])
            if any(m["operation"] == "failed" for m in g["status"]):
                raise RuntimeError(f"entry group {group['id']} failed")
            if g.get("vip_conflict"):
                raise RuntimeError(f"entry group {group['id']} has VIP conflict")
            vrrp = any(
                load(plan / m["node"] / "profile.json").get("vrrp")
                for m in group["members"]
            )
            if g["ready"] != len(group["members"]) or (
                vrrp and sum(bool(m.get("owns_virtual_ip")) for m in g["status"]) != 1
            ):
                return False
            observed = {
                n["id"]: next(
                    (r for r in n.get("routes", []) if r["id"] == group["id"]), {}
                )
                for n in api("/v1/nodes")
            }
            return all(
                {c["instance"] for c in m["candidates"]}
                <= {
                    c["instance"]
                    for c in observed.get(m["node"], {})
                    .get("spec", {})
                    .get("candidates", [])
                }
                for m in group["members"]
            )

        wait_for(ready, f"entry group {group['id']} readiness and ownership", 240)
    print("Fleet tunnel probes and configured entry routes passed")
    print("Controller URL(s): " + ", ".join(cfg["controllers"]))
    print(f"Admin credential (admin_token): {plan / 'fleet.json'}")


def archive_metadata(archive):
    checksum = archive.with_name(archive.name + ".sha256")
    digest = hashlib.sha256()
    with archive.open("rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    value = digest.hexdigest()
    expected = checksum.read_text().split(maxsplit=1) if checksum.is_file() else []
    if not expected or expected[0] != value:
        raise ValueError("archive checksum mismatch")
    with tarfile.open(archive, "r:gz") as tar:
        seen = set()
        files = set()
        total = 0
        for member in tar:
            path = pathlib.PurePosixPath(member.name)
            if (
                path.is_absolute()
                or not path.parts
                or path.parts[0] != "wildpaqet-v4"
                or ".." in path.parts
                or (not member.isfile() and not member.isdir())
                or str(path) in seen
            ):
                raise ValueError("unsafe deployment archive")
            seen.add(str(path))
            if member.isfile():
                files.add(str(path))
            total += member.size
            if total > 2 << 30 or len(seen) > 20000:
                raise ValueError("deployment archive exceeds bounds")
        required = {
            f"wildpaqet-v4/bin/{binary}"
            for binary in ("wildcontrol", *ENGINES, "PLATFORM.txt", "SHA256SUMS")
        }
        if not required <= files:
            raise ValueError(
                "incomplete deployment archive; run complete-v4-bundle.sh for a public release"
            )
        meta = tar.extractfile("wildpaqet-v4/bin/PLATFORM.txt")
        if meta is None:
            raise ValueError("missing archive architecture manifest")
        architecture = meta.read(64).decode().strip()
    if architecture not in ("linux/amd64", "linux/arm64"):
        raise ValueError("unsupported archive architecture")
    return architecture, value


def initialize_schema(dba_path, role):
    require_commands("psql")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", role):
        raise ValueError("invalid provisioned database role")
    path = pathlib.Path(dba_path)
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError("DBA URI file must be private (mode 0600)")
    uri = urllib.parse.urlsplit(path.read_text().strip())
    if (
        uri.scheme not in ("postgres", "postgresql")
        or not uri.username
        or not uri.path.strip("/")
    ):
        raise ValueError("invalid DBA PostgreSQL URI")
    query = dict(urllib.parse.parse_qsl(uri.query))
    if query.get("sslmode") != "verify-full" or not query.get("sslrootcert"):
        raise ValueError("DBA URI requires verified TLS and an explicit trusted CA")
    hosts, ports = [], []
    for address in uri.netloc.rsplit("@", 1)[-1].split(","):
        hostname, sep, p = address.rpartition(":")
        hosts.append(host(hostname if sep else address))
        ports.append(str(port(int(p)) if sep else 5432))
    options = {
        "host": ",".join(hosts),
        "port": ",".join(ports),
        "dbname": urllib.parse.unquote(uri.path.lstrip("/")),
        "user": urllib.parse.unquote(uri.username),
        "password": urllib.parse.unquote(uri.password or ""),
        "sslmode": "verify-full",
        "sslrootcert": query["sslrootcert"],
        "target_session_attrs": "read-write",
    }
    for key in ("sslcert", "sslkey"):
        if key in query:
            options[key] = query[key]
    if any("\n" in v or "\r" in v for v in options.values()):
        raise ValueError("invalid DBA connection parameter")
    with tempfile.TemporaryDirectory() as tmp:
        service = pathlib.Path(tmp) / "pg-service.conf"
        service.write_text(
            "[wildcontrol-bootstrap]\n"
            + "\n".join(f"{k}={v}" for k, v in options.items())
            + "\n"
        )
        service.chmod(0o600)
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env["PGSERVICEFILE"] = str(service)
        run(
            "psql",
            "--dbname=service=wildcontrol-bootstrap",
            "-v",
            "ON_ERROR_STOP=1",
            "-f",
            ROOT / "deploy/postgres/schema.sql",
            env=env,
        )
        run(
            "psql",
            "--dbname=service=wildcontrol-bootstrap",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            f'GRANT USAGE ON SCHEMA wildcontrol TO "{role}"; GRANT SELECT, INSERT, UPDATE ON wildcontrol.state TO "{role}";',
            env=env,
        )


def remote_prerequisites_command(dependencies):
    command = 'set -eu; command -v systemctl >/dev/null || { echo "systemd is required on the target" >&2; exit 2; }; '
    command += 'missing=0; for tool in python3 tar gzip sha256sum mktemp; do command -v "$tool" >/dev/null || missing=1; done; '
    if dependencies:
        command += (
            'command -v apt-get >/dev/null || { echo "--dependencies requires Debian or Ubuntu apt-get" >&2; exit 2; }; '
            'if [ "$missing" -ne 0 ]; then '
            'if [ "$(id -u)" -eq 0 ]; then apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 tar gzip coreutils; '
            "else sudo -n apt-get update; sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 tar gzip coreutils; fi; fi; "
        )
    command += 'for tool in python3 tar gzip sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Missing target command: $tool (use --dependencies)" >&2; exit 2; }; done'
    return command


def deploy(plan, archives, dependencies, schema_admin):
    require_commands("ssh", "scp")
    plan = plan.resolve()
    cfg = load(plan / "fleet.json")
    artifacts = {}
    for archive in archives:
        archive = archive.resolve()
        architecture, digest = archive_metadata(archive)
        if architecture in artifacts:
            raise ValueError("duplicate archive architecture")
        artifacts[architecture] = (archive, digest)
    ssh_flags = [
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=10",
    ]
    ordered = sorted(cfg["hosts"], key=lambda n: 0 if "controller" in n["roles"] else 1)
    host_artifacts = {}
    # Preflight all SSH targets and privileges before installing on any host.
    for n in ordered:
        target = n["ssh"]
        identity(n["id"])
        if not re.fullmatch(
            r"(?:[A-Za-z_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*", target
        ):
            raise ValueError("unsafe SSH target")
        remote_arch = run(
            "ssh",
            *ssh_flags,
            target,
            'if [ "$(id -u)" -ne 0 ]; then sudo -n true || exit 2; fi; uname -sm',
            capture=True,
        )
        selected = {"Linux x86_64": "linux/amd64", "Linux aarch64": "linux/arm64"}.get(
            remote_arch
        )
        if selected not in artifacts:
            raise ValueError(f"no matching deployment archive for {n['id']}")
        host_artifacts[n["id"]] = artifacts[selected]
    # Bootstrap transfer and Python prerequisites only after every SSH target
    # has passed identity, privilege, and architecture preflight.
    for n in ordered:
        run("ssh", *ssh_flags, n["ssh"], remote_prerequisites_command(dependencies))
    if schema_admin:
        initialize_schema(schema_admin, cfg.get("database_user", ""))
    for n in ordered:
        target = n["ssh"]
        identity(n["id"])
        if not re.fullmatch(
            r"(?:[A-Za-z_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*", target
        ):
            raise ValueError("unsafe SSH target")
        remote = run(
            "ssh", *ssh_flags, target, "mktemp -d /tmp/wild-v4-XXXXXXXX", capture=True
        )
        if not re.fullmatch(r"/tmp/wild-v4-[A-Za-z0-9]+", remote):
            raise RuntimeError("unexpected remote directory")
        try:
            archive, digest = host_artifacts[n["id"]]
            run(
                "scp",
                *ssh_flags,
                str(archive),
                target + ":" + remote + "/bundle.tar.gz",
            )
            run(
                "scp",
                *ssh_flags,
                "-r",
                str(plan / n["id"]),
                target + ":" + remote + "/profile",
            )
            command = f"set -eu; cd {shlex.quote(remote)}; printf '%s  bundle.tar.gz\\n' {digest} | sha256sum -c -; tar -xzf bundle.tar.gz; "
            command += f"if [ $(id -u) -eq 0 ]; then bash wildpaqet-v4/scripts/setup-v4.sh apply profile {'--dependencies' if dependencies else ''}; else sudo -n bash wildpaqet-v4/scripts/setup-v4.sh apply profile {'--dependencies' if dependencies else ''}; fi"
            run("ssh", *ssh_flags, target, command)
        finally:
            if (
                subprocess.run(
                    ["ssh", *ssh_flags, target, f"rm -rf -- {shlex.quote(remote)}"]
                ).returncode
                != 0
            ):
                print(
                    f"Could not remove private temporary upload on {n['id']}",
                    file=sys.stderr,
                )
    provision(plan)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    q = sub.add_parser("plan")
    q.add_argument("inventory", type=pathlib.Path)
    q.add_argument("output", type=pathlib.Path)
    q = sub.add_parser("apply")
    q.add_argument("profile", type=pathlib.Path)
    q.add_argument("--dependencies", action="store_true")
    q = sub.add_parser("deploy")
    q.add_argument("plan", type=pathlib.Path)
    q.add_argument("archive", type=pathlib.Path)
    q.add_argument("--extra-archive", type=pathlib.Path, action="append", default=[])
    q.add_argument("--dependencies", action="store_true")
    q.add_argument("--schema-admin-dsn-file")
    q = sub.add_parser("install")
    q.add_argument("inventory", type=pathlib.Path)
    q.add_argument("archive", type=pathlib.Path)
    q.add_argument("--plan-dir", type=pathlib.Path, required=True)
    q.add_argument("--extra-archive", type=pathlib.Path, action="append", default=[])
    q.add_argument("--dependencies", action="store_true")
    q.add_argument("--schema-admin-dsn-file")
    q = sub.add_parser("provision")
    q.add_argument("plan", type=pathlib.Path)
    q = sub.add_parser("verify")
    q.add_argument("plan", type=pathlib.Path)
    args = p.parse_args()
    if args.command == "plan":
        prepare(args.inventory, args.output)
    elif args.command == "apply":
        apply(args.profile, args.dependencies)
    elif args.command == "deploy":
        deploy(
            args.plan,
            [args.archive, *args.extra_archive],
            args.dependencies,
            args.schema_admin_dsn_file,
        )
    elif args.command == "install":
        if not args.plan_dir.exists():
            prepare(args.inventory, args.plan_dir)
        else:
            inventory_hash = hashlib.sha256(
                json.dumps(
                    load(args.inventory), sort_keys=True, separators=(",", ":")
                ).encode()
            ).hexdigest()
            if (
                load(args.plan_dir / "fleet.json").get("inventory_hash")
                != inventory_hash
            ):
                raise ValueError(
                    "inventory differs from existing private deployment plan"
                )
        deploy(
            args.plan_dir,
            [args.archive, *args.extra_archive],
            args.dependencies,
            args.schema_admin_dsn_file,
        )
    else:
        provision(args.plan, mutate=args.command == "provision")


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        RuntimeError,
        OSError,
        subprocess.CalledProcessError,
        KeyError,
    ) as error:
        # Subprocess commands may contain connection configuration; avoid exposing them.
        print(
            f"Deployment failed: {type(error).__name__}"
            if isinstance(error, subprocess.CalledProcessError)
            else f"Deployment failed: {error}",
            file=sys.stderr,
        )
        sys.exit(1)
