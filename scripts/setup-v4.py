#!/usr/bin/env python3
"""Plan and deploy a WildControl fleet using explicit, trusted SSH hosts."""

import argparse
import base64
import contextlib
import filecmp
import fcntl
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import platform
import re
import runpy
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
SSH_FLAGS = (
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ConnectTimeout=10",
)
MANAGED_SSH = re.compile(r"wp-managed-[0-9a-f]{24}")
MANAGED_SSH_DIR = ETC / "ssh"
CAPTURE_SSH_ERRORS = False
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
APT_OPTIONS = (
    "-o", "Acquire::Retries=1",
    "-o", "Acquire::http::Timeout=30",
    "-o", "Acquire::https::Timeout=30",
)


def run(*args, capture=False, env=None, quiet=False, timeout=None):
    capture_ssh = CAPTURE_SSH_ERRORS and args[0] in ("ssh", "scp")
    result = subprocess.run(
        list(map(str, args)),
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if quiet or capture_ssh else None,
        errors="replace" if capture_ssh else None,
        env=dict(env if env is not None else os.environ, LC_ALL="C") if capture_ssh else env,
        timeout=timeout,
    )
    return result.stdout.strip() if capture else None


def require_commands(*commands):
    missing = [command for command in commands if not shutil.which(command)]
    if missing:
        raise RuntimeError("missing required commands: " + ", ".join(missing))


def load(path):
    return json.loads(pathlib.Path(path).read_text())


def write(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as staged:
        temporary = pathlib.Path(staged.name)
        try:
            staged.write(json.dumps(value, indent=2) + "\n")
            staged.flush()
            os.fsync(staged.fileno())
            temporary.chmod(0o600)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


@contextlib.contextmanager
def fleet_lock(plan):
    pending = plan / ".onboarding"
    pending.mkdir(mode=0o700, exist_ok=True)
    with (pending / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("another fleet installation or upgrade is in progress") from error
        yield


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
        raise ValueError("invalid identity")
    return value


def ssh_target(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"(?:[A-Za-z_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*", value
    ):
        raise ValueError("invalid SSH target (use user@host or an SSH alias)")
    return value


def ssh_flags(target):
    """Use a root-owned per-node SSH config for panel-provisioned identities."""
    target = ssh_target(target)
    if not MANAGED_SSH.fullmatch(target):
        return SSH_FLAGS
    config = MANAGED_SSH_DIR / target / "config"
    if config.is_symlink() or not config.is_file() or config.stat().st_uid != 0 or config.stat().st_mode & 0o077:
        raise ValueError("managed SSH identity is unavailable")
    return (*SSH_FLAGS, "-F", str(config))


def managed_ssh_authorization(target):
    directory = MANAGED_SSH_DIR / target
    metadata = load(directory / "identity.json")
    key = (directory / "id_ed25519.pub").read_text().strip()
    return {"user": metadata["user"], "key": "no-agent-forwarding,no-X11-forwarding,no-pty " + key}


def validate_managed_ssh_authorization(value):
    if not isinstance(value, dict) or set(value) != {"user", "key"}:
        raise ValueError("invalid management key profile")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", value["user"]):
        raise ValueError("invalid management SSH user")
    if not re.fullmatch(r"no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 [A-Za-z0-9+/=]+ wp-managed-[0-9a-f]{24}", value["key"]):
        raise ValueError("invalid management SSH key")
    return value


def host(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", value
    ):
        raise ValueError("use an IPv4 address or DNS hostname")
    return value


def panel_domain(value):
    value = host(value).lower().rstrip(".")
    labels = value.split(".")
    if (
        len(labels) < 2
        or len(value) > 240
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        )
    ):
        raise ValueError(
            "public panel requires a DNS hostname, such as panel.example.com"
        )
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("public panel certificate requires a DNS hostname")


def acme_email(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[^\s@]+@[^\s@]+\.[^\s@]+", value
    ):
        raise ValueError("enter a valid ACME account email address")
    return value


def acme_webroot(value):
    if not isinstance(value, str) or not re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", value):
        raise ValueError("enter an absolute ACME webroot directory")
    if any(part in (".", "..") for part in value.split("/")):
        raise ValueError("ACME webroot must use a canonical directory path")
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
        direction = t.get("direction", "reverse" if t["engine"] == "wildback" else "direct")
        if direction not in ("direct", "reverse"):
            raise ValueError("invalid tunnel direction")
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
            "both" if t["engine"] == "wildback" and direction == "reverse" and t["protocol"] == "both" else "tcp",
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
        network = (
            "udp"
            if t["engine"] == "wildspeed"
            and t["carrier"] in ("quic", "quicv2", "kcp")
            else "tcp"
        )
        listener = "entry" if direction == "reverse" else "exit"
        reserve(t[listener], f"{t[listener + '_bind']}:{t['tunnel_port']}", network)
        if t["engine"] == "wildguard":
            reserve(t["entry"], t["entry_metrics"], "tcp")
            reserve(t["exit"], t["exit_metrics"], "tcp")
            if direction == "reverse":
                if endpoint(t.get("entry_transport", ""))[0] != "127.0.0.1":
                    raise ValueError("reverse WildGuard requires a separate private carrier listener")
                reserve(t["entry"], t["entry_transport"], "tcp")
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
        if not 1 <= len(ids) <= 8 or len(ids) != len(set(ids)):
            raise ValueError("route requires one to eight distinct candidates")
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
    public_domain = None
    public_webroot = None
    if inventory.get("panel_domain"):
        if len(controllers) != 1 or any("lb" in n["roles"] for n in hosts) or cp == 80:
            raise ValueError(
                "standalone public panel needs one Controller, no management LB and an HTTPS port other than 80"
            )
        public_domain = panel_domain(inventory["panel_domain"])
        public_email = acme_email(inventory["panel_email"])
        if inventory.get("panel_acme_webroot"):
            public_webroot = acme_webroot(inventory["panel_acme_webroot"])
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
    urls = [f"https://{public_domain or n['address']}:{cp}" for n in controllers]
    admin = secrets.token_hex(32)
    nodes = {n["id"]: secrets.token_hex(32) for n in hosts if "agent" in n["roles"]}
    probes = {n["id"]: secrets.token_hex(32) for n in hosts if "probe" in n["roles"]}
    profiles = {}
    for n in hosts:
        if "agent" in n["roles"]:
            profile = {"tunnel_host": n.get("tunnel_host", n["address"])}
            if n["id"] in probes:
                profile.update(probe_port=pp, probe_token=probes[n["id"]])
            reserved = [cp] if "controller" in n["roles"] else []
            if public_domain and "controller" in n["roles"]:
                reserved.append(80)
            if reserved:
                profile["reserved_ports"] = reserved
            profiles[n["id"]] = profile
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
            direction = t.get("direction", "reverse" if t["engine"] == "wildback" else "direct")
            t.setdefault("server_name", t["entry_host"] if direction == "reverse" else t["exit_host"])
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
            "controller_url": f"https://{public_domain or node['address']}:{cp}",
        }
        if "controller" in roles:
            if public_domain:
                profile["acme"] = {"domain": public_domain, "email": public_email}
                if public_webroot:
                    profile["acme"]["webroot"] = public_webroot
            else:
                cert(
                    directory,
                    "controller",
                    node["address"],
                    ca,
                    [name + ".wildcontrol.internal"],
                )
            cfg = {
                "listen": f"0.0.0.0:{cp}",
                "certificate": str(
                    ETC / ("controller-acme.pem" if public_domain else "controller.crt")
                ),
                "key": str(
                    ETC / ("controller-acme.pem" if public_domain else "controller.key")
                ),
                "admin_token": admin,
                "nodes": nodes,
                "node_profiles": profiles,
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
                "sync_interval_seconds": 2,
            }
            if database:
                cfg.update(controllers=urls, controller_cluster=cluster)
            else:
                cfg["controller"] = urls[0]
            if (
                inventory.get("easy_install")
                or profile["vrrp"]
                or any(m["node"] == name for g in groups for m in g["members"])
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
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=str(ca))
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
    authorization = profile.get("managed_ssh_authorization")
    if authorization:
        validate_managed_ssh_authorization(authorization)
        marker = ETC / "managed-ssh.json"
        if marker.is_symlink() or marker.exists() and load(marker) != authorization:
            raise ValueError("existing management SSH authorization differs")
    cluster = identity(profile["cluster"])
    roles = profile["roles"]
    if not roles or not set(roles) <= {"controller", "agent", "probe", "lb"}:
        raise ValueError("invalid profile roles")
    acme = profile.get("acme")
    if acme:
        if "controller" not in roles:
            raise ValueError("panel ACME certificate requires a Controller role")
        webroot = acme_webroot(acme["webroot"]) if acme.get("webroot") else None
        acme = {
            "domain": panel_domain(acme["domain"]),
            "email": acme_email(acme["email"]),
            "webroot": webroot,
        }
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
        if role == "controller" and acme:
            continue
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
        if acme or "agent" in roles:
            packages.append("certbot")
        print("Updating target package repositories...", flush=True)
        run("apt-get", "update", *APT_OPTIONS)
        run(
            "apt-get",
            "install",
            *APT_OPTIONS,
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
    if acme:
        require_commands("certbot", "openssl")
    if (
        "agent" in roles
        and not pathlib.Path("/etc/ssl/certs/ca-certificates.crt").is_file()
    ):
        raise RuntimeError(
            "system CA bundle missing; install ca-certificates or use --dependencies"
        )
    installer = ROOT / "scripts/install-v4-service.sh"
    # Create the shared directory with an explicit mode despite the private umask.
    if not ETC.is_dir():
        run("install", "-d", "-m", "0755", ETC)
    if "agent" in roles and set(roles) <= {"agent", "probe"}:
        # Record ownership before service preparation can leave partial files.
        agent = load(directory / "agent.json")
        marker = ETC / "node-ownership.json"
        ownership = {"id": identity(profile["id"]),
                     "agent_digest": hashlib.sha256(agent["token"].encode()).hexdigest(),
                     "ca_digest": hashlib.sha256((directory / "fleet-ca.crt").read_bytes()).hexdigest()}
        if marker.is_symlink() or marker.exists() and load(marker) != ownership:
            raise ValueError("existing installation ownership differs")
        if marker.is_file() and not ETC.is_symlink():
            directory_info = ETC.stat()
            if directory_info.st_uid == 0 and directory_info.st_mode & 0o7777 == 0o700:
                # Resume a matching enrollment left by the old mkdir under umask 077.
                ETC.chmod(0o755)
        write(marker, ownership)
    for role in roles:
        if role != "lb":
            run("bash", installer, "--prepare", role)
    if authorization:
        write(ETC / "managed-ssh.json", authorization)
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
            if profile.get("management_hostname"):
                hostname = host(profile["management_hostname"])
                scoped_hosts = pathlib.Path(tmp) / "management-hosts"
                scoped_hosts.write_text(f"127.0.0.1 {hostname}\n" + pathlib.Path("/etc/hosts").read_text())
                install_identical(scoped_hosts, ETC / "management-hosts", mode="0644")
                f = pathlib.Path(tmp) / "management-hosts.conf"
                f.write_text(f"[Service]\nBindReadOnlyPaths={ETC}/management-hosts:/etc/hosts\n")
                install_identical(f, drop / "60-management-hosts.conf", mode="0644")
    for role in roles:
        if role == "lb":
            continue
        name = "probe-server.json" if role == "probe" else role + ".json"
        group = "wildcontrol-" + role
        install_identical(directory / name, ETC / name, group)
        if role == "controller" and acme:
            run(
                "bash",
                ROOT / "scripts/install-panel-certificate.sh",
                acme["domain"],
                acme["email"],
                "wildcontrol-" + cluster,
                *([acme["webroot"]] if acme["webroot"] else []),
            )
        else:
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
    if cfg["tunnels"] or cfg["routes"] or cfg["entry_groups"]:
        print("Fleet tunnel probes and configured entry routes passed")
    else:
        print(
            "All installed agents are online. Configure your tunnels in the web panel."
        )
    print("Controller URL(s): " + ", ".join(cfg["controllers"]))
    print(f"Admin credential (admin_token): {plan / 'fleet.json'}")


def easy_inventory(read=input):
    """Ask only for server identities and management access, never tunnels."""

    def ask(prompt, default=None):
        value = read(
            prompt + (f" [{default}]" if default is not None else "") + ": "
        ).strip()
        return value or default or ""

    address = host(ask("Controller / first server IP or DNS"))
    controller_ssh = ssh_target(ask("SSH login", "root@" + address))
    controller_name = identity(ask("Server name", "entry"))
    while True:
        try:
            panel_port = port(int(ask("HTTPS web panel port", "8443")))
            break
        except ValueError:
            print("Enter a valid port from 1 to 65535.")
    while True:
        domain = ask("Panel public DNS domain (blank = private CA)")
        if not domain:
            break
        try:
            domain = panel_domain(domain)
            if panel_port == 80:
                print("For a public certificate choose an HTTPS port other than 80.")
                panel_port = port(int(ask("HTTPS panel port", "8443")))
                if panel_port == 80:
                    continue
            break
        except ValueError as error:
            print(error)
    acme = {}
    if domain:
        if panel_port == 80:
            raise ValueError("the public panel cannot listen on HTTP challenge port 80")
        while True:
            try:
                email = acme_email(ask("Let's Encrypt account email"))
                break
            except ValueError as error:
                print(error)
        acme = {"panel_domain": domain, "panel_email": email}
        while True:
            try:
                webroot = ask("Existing web server ACME webroot (blank = Certbot listens on TCP 80)")
                if webroot:
                    acme["panel_acme_webroot"] = acme_webroot(webroot)
                break
            except ValueError as error:
                print(error)
        print(
            "Point the domain's public IPv4 DNS record to the Controller and permit inbound TCP 80 for automatic issuance and renewal."
        )
    nodes = [
        {
            "id": controller_name,
            "address": address,
            "ssh": controller_ssh,
            "roles": ["controller", "agent", "probe"],
        }
    ]
    print("The first Controller is also an Agent. Add other servers from Servers in the web panel after installation.")
    return {
        "cluster": "wildcontrol-easy",
        "controller_port": panel_port,
        "probe_port": 25100,
        "easy_install": True,
        "hosts": nodes,
        **acme,
    }


def ensure_ssh_access(hosts):
    require_commands("ssh", "ssh-keygen", "ssh-copy-id")
    for node in hosts:
        target = ssh_target(node["ssh"])
        if CAPTURE_SSH_ERRORS and MANAGED_SSH.fullmatch(target):
            run("ssh", *ssh_flags(target), target, "true")
            continue
        if (
            subprocess.run(
                ["ssh", *ssh_flags(target), target, "true"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            == 0
        ):
            continue
        if MANAGED_SSH.fullmatch(target):
            raise RuntimeError("managed SSH authentication failed; retry the server installation from the panel")
        print(
            f"SSH key access to {target} has not been established. Verify the presented host fingerprint with your provider before accepting it."
        )
        if input(
            "Authorize SSH key setup using ssh-copy-id? [y/N]: "
        ).strip().lower() not in ("y", "yes"):
            raise RuntimeError(
                f"configure trusted key-based SSH access to {target} and retry"
            )
        ssh_dir = pathlib.Path.home() / ".ssh"
        if not any(ssh_dir.glob("*.pub")):
            key = ssh_dir / "id_ed25519"
            if key.exists():
                raise RuntimeError(
                    "an existing SSH key has no public key file; restore the public key before continuing"
                )
            ssh_dir.mkdir(mode=0o700, exist_ok=True)
            run("ssh-keygen", "-t", "ed25519", "-N", "", "-f", key)
        run("ssh-copy-id", "-o", "StrictHostKeyChecking=ask", target)
        run("ssh", *ssh_flags(target), target, "true")


def easy_plan(plan):
    if plan.exists():
        cfg = load(plan / "fleet.json")
        print(f"Reusing private deployment plan: {plan}")
        ensure_ssh_access(cfg["hosts"])
        return
    inventory = easy_inventory()
    ensure_ssh_access(inventory["hosts"])
    with tempfile.TemporaryDirectory() as tmp:
        source = pathlib.Path(tmp) / "inventory.json"
        write(source, inventory)
        prepare(source, plan)
    write(plan / "inventory.json", inventory)


def ssh_architectures(hosts):
    require_commands("ssh")
    architectures = {}
    for node in hosts:
        name, target = identity(node["id"]), ssh_target(node["ssh"])
        print(f"Checking SSH access and architecture for {name}...", file=sys.stderr, flush=True)
        remote_arch = run(
            "ssh",
            *ssh_flags(target),
            target,
            'if [ "$(id -u)" -ne 0 ]; then sudo -n true || exit 2; fi; uname -sm',
            capture=True,
        )
        selected = {"Linux x86_64": "linux/amd64", "Linux aarch64": "linux/arm64"}.get(
            remote_arch
        )
        if selected is None:
            raise ValueError(f"unsupported server architecture for {name}")
        architectures[name] = selected
    return architectures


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
        options = shlex.join(APT_OPTIONS)
        command += (
            'command -v apt-get >/dev/null || { echo "--dependencies requires Debian or Ubuntu apt-get" >&2; exit 2; }; '
            'if [ "$missing" -ne 0 ]; then '
            f'if [ "$(id -u)" -eq 0 ]; then apt-get update {options}; DEBIAN_FRONTEND=noninteractive apt-get install {options} -y --no-install-recommends python3 tar gzip coreutils; '
            f"else sudo -n apt-get update {options}; sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install {options} -y --no-install-recommends python3 tar gzip coreutils; fi; fi; "
        )
    command += 'for tool in python3 tar gzip sha256sum mktemp; do command -v "$tool" >/dev/null || { echo "Missing target command: $tool (use --dependencies)" >&2; exit 2; }; done'
    return command


def pull_release_bundle(archive, target, flags, remote):
    """Pull the published bundle from the target when bulk SSH upload fails."""
    with tarfile.open(archive, "r:gz") as package:
        script = package.extractfile("wildpaqet-v4/scripts/easy-install-v4.sh").read(32768).decode()
        match = re.search(r"(?m)^tag=(core-v4\.\d{1,5}\.\d{1,5}(?:-rc\.\d{1,5})?)$", script)
        if not match:
            raise ValueError("no verified release tag in deployment archive")
        tag = match.group(1)
        arch = package.extractfile("wildpaqet-v4/bin/PLATFORM.txt").read(64).decode().strip()
        manifest = package.extractfile("wildpaqet-v4/bin/SHA256SUMS").read(4096).decode().strip()
    if arch not in ("linux/amd64", "linux/arm64"):
        raise ValueError("invalid release architecture")
    filename = "wildpaqet-v4-" + arch.replace("/", "-") + ".tar.gz"
    repository = "infowild/WildPaqet-Tunnel"
    url = f"https://github.com/{repository}/releases/download/{tag}/{filename}"
    endpoint = f"https://api.github.com/repos/{repository}/releases/tags/{tag}"
    request = urllib.request.Request(endpoint, headers={"Accept": "application/vnd.github+json", "User-Agent": "WildControl"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=15) as response:
        metadata = json.loads(response.read(1 << 20))
    if metadata.get("tag_name") != tag or metadata.get("draft") or not metadata.get("published_at"):
        raise ValueError("release is unavailable")
    asset = next(a for a in metadata["assets"] if a["name"] == filename)
    checksum = asset.get("digest", "")
    size = asset.get("size")
    if asset.get("browser_download_url") != url or asset.get("state") != "uploaded" or not re.fullmatch(r"sha256:[0-9a-f]{64}", checksum) or type(size) is not int or not 0 < size <= 2 << 30:
        raise ValueError("unverified release download metadata")
    digest = checksum.removeprefix("sha256:")
    destination = remote + "/bundle.tar.gz"
    curl = shlex.join(["curl", "-4", "--fail", "--location", "--silent", "--show-error", "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "15",
                       "--max-time", "300", "--max-filesize", str(size), "--output", destination, url])
    download = """import sys, urllib.request
url, path, size = sys.argv[1], sys.argv[2], int(sys.argv[3])
with urllib.request.urlopen(url, timeout=15) as response, open(path, 'wb') as output:
    if not response.geturl().startswith('https://'):
        raise ValueError('insecure release redirect')
    total = 0
    while block := response.read(65536):
        total += len(block)
        if total > size:
            raise ValueError('release exceeds expected size')
        output.write(block)
    if total != size:
        raise ValueError('incomplete release download')
"""
    command = f"if command -v curl >/dev/null; then {curl}; else {shlex.join(['python3', '-c', download, url, destination, str(size)])}; fi"
    verify = shlex.join(["sha256sum", "--check", "--strict"])
    verification = f"printf '%s  %s\\n' {digest} {destination} | {verify}"
    run("ssh", *flags, target, command + " && " + verification, timeout=330)
    actual = run("ssh", *flags, target, f"tar -xOf {destination} wildpaqet-v4/bin/SHA256SUMS", capture=True)
    if actual != manifest:
        raise ValueError("downloaded release binary manifest differs from the private verified archive")
    return digest


def transfer_profile_chunks(profile, target, flags, remote):
    directory = remote + "/profile"
    # The enclosing directory was created exclusively for this deployment.
    run("ssh", *flags, target, f"rm -rf -- {directory} && mkdir -m 700 {directory}")
    for file in sorted(profile.iterdir()):
        if not file.is_file() or file.is_symlink() or not re.fullmatch(r"[A-Za-z0-9_.-]+", file.name):
            raise ValueError("unexpected private profile member")
        destination = directory + "/" + file.name
        run("ssh", *flags, target, f"umask 077; : > {destination}")
        contents = file.read_bytes()
        for offset in range(0, len(contents), 1024):
            command = f"umask 077; dd of={destination} bs=1 seek={offset} conv=notrunc status=none"
            # Keep private profile bytes in SSH stdin and verify each complete
            # file. Repeating an interrupted write at the same offset is safe.
            for attempt in range(2):
                try:
                    subprocess.run(["ssh", *flags, target, command], input=contents[offset:offset+1024],
                                   check=True, timeout=30, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE if CAPTURE_SSH_ERRORS else None)
                    break
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    if attempt == 1:
                        raise
        received = run("ssh", *flags, target, f"sha256sum {destination}", capture=True).split()[0]
        if received != hashlib.sha256(contents).hexdigest():
            raise ValueError("private profile file checksum mismatch")


def transfer_profile(node, profile, archive, digest, dependencies, upload_record=None):
    target = ssh_target(node["ssh"])
    flags = ssh_flags(target)
    remote = run("ssh", *flags, target, "mktemp -d /tmp/wild-v4-XXXXXXXX", capture=True)
    if not re.fullmatch(r"/tmp/wild-v4-[A-Za-z0-9]{8}", remote):
        raise RuntimeError("unexpected remote directory")
    recorded = False
    try:
        if upload_record is not None:
            record = load(upload_record)
            record.setdefault("uploads", []).append(remote)
            write(upload_record, record)
            recorded = True
        pulled = False
        try:
            run("scp", *flags, str(archive), target + ":" + remote + "/bundle.tar.gz", timeout=120 if MANAGED_SSH.fullmatch(target) else 300)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            print("Bulk SSH upload failed; testing verified release download on target.", flush=True)
            digest = pull_release_bundle(archive, target, flags, remote)
            pulled = True
        if profile is not None:
            if pulled:
                transfer_profile_chunks(profile, target, flags, remote)
            else:
                try:
                    run("scp", *flags, "-r", str(profile), target + ":" + remote + "/profile", timeout=60)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    transfer_profile_chunks(profile, target, flags, remote)
        command = f"set -eu; cd {shlex.quote(remote)}; printf '%s  bundle.tar.gz\\n' {digest} | sha256sum -c -; tar -xzf bundle.tar.gz; "
        action = "upgrade-local" if profile is None else "apply profile" + (" --dependencies" if dependencies else "")
        command += f"if [ $(id -u) -eq 0 ]; then bash wildpaqet-v4/scripts/setup-v4.sh {action}; else sudo -n bash wildpaqet-v4/scripts/setup-v4.sh {action}; fi"
        run("ssh", *flags, target, command)
    finally:
        try:
            removed = subprocess.run(["ssh", *flags, target, f"rm -rf -- {shlex.quote(remote)}"], timeout=20).returncode == 0
        except (subprocess.SubprocessError, OSError):
            removed = False
        if removed and recorded:
            record = load(upload_record)
            record["uploads"] = [path for path in record.get("uploads", []) if path != remote]
            write(upload_record, record)
        if not removed:
            print(f"Could not remove private temporary upload on {node['id']}", file=sys.stderr)


def upgrade_local():
    """Activate the verified release and retain the previous host on failure."""
    if os.geteuid() != 0:
        raise ValueError("upgrade requires root")
    expected = "linux/" + {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), "unsupported")
    if (ROOT / "bin/PLATFORM.txt").read_text().strip() != expected:
        raise ValueError("archive architecture does not match host")
    subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=ROOT / "bin", check=True)
    roles = [role for role, file in (("controller", "controller.json"), ("probe", "probe-server.json"),
                                     ("agent", "agent.json")) if (ETC / file).is_file()]
    if not roles:
        raise RuntimeError("no installed WildControl services found")
    services = ["wildcontrol-" + role for role in roles]
    for service in services:
        run("systemctl", "is-active", "--quiet", service)
    overlay = contextlib.nullcontext()
    if "controller" in roles:
        prepare = runpy.run_path(str(ROOT / "scripts/panel_overlay.py"))["prepare"]
        overlay = prepare(ROOT / "deploy/panel-ui", ETC)
    with overlay as activate_ui:
        upgrade_binaries(services, activate_ui)


def upgrade_binaries(services, activate_ui):
    installed = pathlib.Path(BIN)
    binaries = ("wildcontrol", *ENGINES)
    for name in binaries:
        path = installed / name
        if not path.is_file() or path.is_symlink() or path.stat().st_uid != 0:
            raise RuntimeError("unexpected installed binary: " + name)
    if all(filecmp.cmp(ROOT / "bin" / name, installed / name, shallow=False) for name in binaries):
        if activate_ui:
            activate_ui()
        print("Host already has this release.")
        return

    def activate(source):
        for name in binaries:
            fd, temp = tempfile.mkstemp(prefix=".upgrade-", dir=installed)
            os.close(fd)
            try:
                run("install", "-m", "0755", source / name, temp)
                pathlib.Path(temp).replace(installed / name)
            finally:
                pathlib.Path(temp).unlink(missing_ok=True)
        for service in services:
            run("systemctl", "start", service)
        time.sleep(3)
        for service in services:
            run("systemctl", "is-active", "--quiet", service)

    previous = pathlib.Path(tempfile.mkdtemp(prefix="wild-upgrade-"))
    for name in binaries:
        shutil.copyfile(installed / name, previous / name)
    try:
        run("systemctl", "stop", *reversed(services))
        activate(ROOT / "bin")
        if activate_ui:
            activate_ui()
    except BaseException as failure:
        try:
            run("systemctl", "stop", *reversed(services))
            activate(previous)
        except Exception as rollback:
            raise RuntimeError(f"activation and rollback failed; previous binaries retained at {previous}") from rollback
        shutil.rmtree(previous)
        raise RuntimeError("new release failed activation; previous binaries restored") from failure
    shutil.rmtree(previous)
    print("Verified upgrade completed; existing service configurations and state retained.")


def upgrade_fleet(plan, archives):
    cfg, api = api_client(plan)
    if any(job["state"] == "pending" for job in api("/v1/jobs")):
        raise RuntimeError("finish pending panel operations before upgrading")
    expected = {n["id"] for n in cfg["hosts"] if "agent" in n["roles"]}
    nodes = api("/v1/nodes")
    if not expected <= {n["id"] for n in nodes if n["online"]}:
        raise RuntimeError("all Agents in the private plan must be online before upgrading")
    ready = {(n["id"], r["id"]) for n in nodes if n["online"] for r in n.get("routes", []) if r.get("ready")}
    available = {}
    for archive in archives:
        arch, digest = archive_metadata(archive)
        if arch in available:
            raise ValueError("duplicate archive architecture")
        available[arch] = (archive, digest)
    # Upgrade standalone Agents first. New Agents understand all old operations.
    ordered = sorted(cfg["hosts"], key=lambda n: "controller" in n["roles"])
    architectures = ssh_architectures(ordered)
    if not set(architectures.values()) <= available.keys():
        raise ValueError("missing archive for an installed server")
    for node in ordered:
        if not ({"controller", "agent", "probe"} & set(node["roles"])):
            continue
        print(f"Upgrading {node['id']}...", flush=True)
        archive, digest = available[architectures[node["id"]]]
        transfer_profile(node, None, archive, digest, False)
        after_activation = None

        def recovered():
            nonlocal after_activation
            reported = api("/v1/nodes")
            if after_activation is None:
                # Uploads can take several heartbeats. Start the comparison
                # after activation so a report from an old process cannot pass.
                after_activation = {n["id"]: n.get("last_seen") for n in reported}
                return False
            fresh = [n for n in reported if n["online"] and n.get("last_seen")
                     and n["last_seen"] != after_activation.get(n["id"])]
            return (expected <= {n["id"] for n in fresh}
                    and ready <= {(n["id"], r["id"]) for n in fresh for r in n.get("routes", []) if r.get("ready")})

        wait_for(recovered, f"fresh Agent reports and previously ready routes after upgrading {node['id']}", 240)
    configure_panel_enrollment(plan, archives)
    print("Fleet upgrade completed and previously ready routes verified.")


def configure_panel_enrollment(plan, archives):
    """Enable panel installation only where the original private plan is held."""
    controller = ETC / "controller.json"
    if os.geteuid() != 0 or not controller.is_file():
        return
    plan = plan.resolve()
    cfg = load(plan / "fleet.json")
    if not hmac.compare_digest(load(controller).get("admin_token", ""), cfg["admin_token"]):
        return
    for path in (plan, plan / "fleet.json", plan / "ca", plan / "ca/ca.key"):
        if path.is_symlink() or path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
            raise ValueError("panel installation requires a root-private original fleet plan")
    state = pathlib.Path("/var/lib/wildcontrol-enrollment")
    installer = pathlib.Path(BIN) / "installer"
    for directory in (state, state / "bundles", installer):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if directory.is_symlink() or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o077:
            raise ValueError("installer directory must be root-private")
    members = {
        "scripts/setup-v4.py": installer / "setup-v4.py",
        "scripts/enrollment_service.py": installer / "enrollment_service.py",
        "scripts/ssh-askpass.sh": installer / "ssh-askpass.sh",
        "scripts/remove-enrolled-node.py": installer / "remove-enrolled-node.py",
        "scripts/fleet_update.py": installer / "fleet_update.py",
        "deploy/systemd/wildcontrol-enrollment.service": pathlib.Path("/etc/systemd/system/wildcontrol-enrollment.service"),
    }
    cached = {}
    with tempfile.TemporaryDirectory(dir=state, prefix="update-") as tmp:
        staged = pathlib.Path(tmp)
        for archive in archives:
            architecture, digest = archive_metadata(archive)
            if architecture in cached:
                raise ValueError("duplicate installer archive architecture")
            filename = architecture.replace("/", "-") + ".tar.gz"
            destination = state / "bundles" / filename
            shutil.copyfile(archive, staged / filename)
            (staged / (filename + ".sha256")).write_text(f"{digest}  {filename}\n")
            if archive_metadata(staged / filename) != (architecture, digest):
                raise ValueError("installer archive changed during copy")
            cached[architecture] = str(destination)
        if not cached:
            raise ValueError("no release archives available")
        first_archive = pathlib.Path(next(iter(cached.values()))).name
        with tarfile.open(staged / first_archive, "r:gz") as tar:
            for index, member in enumerate(members):
                source = tar.getmember("wildpaqet-v4/" + member)
                if not source.isfile() or source.size > 2 << 20:
                    raise ValueError("invalid installer component")
                (staged / str(index)).write_bytes(tar.extractfile(source).read())
        # The caller holds the shared fleet-plan lock.
        service = "wildcontrol-enrollment.service"
        subprocess.run(["systemctl", "stop", service], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for path in cached.values():
            filename = pathlib.Path(path).name
            for suffix in ("", ".sha256"):
                source = staged / (filename + suffix)
                source.chmod(0o600)
                source.replace(path + suffix)
        for index, destination in enumerate(members.values()):
            # install handles a potential separate /usr or /etc filesystem.
            mode = "0644" if destination.suffix == ".service" else "0700" if destination.name == "ssh-askpass.sh" else "0600"
            run("install", "-m", mode, staged / str(index), destination)
        write(ETC / "enrollment-service.json", {"plan": str(plan), "archives": cached})
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", service)
        run("systemctl", "is-active", "--quiet", service)
    print("Panel SSH enrollment enabled on the original management host.")


def enrollment_prepare(plan, output, code=None):
    """Keep the private signing key and SSH credentials on the management host."""
    if os.geteuid() != 0:
        raise ValueError("server enrollment must run as root on the management host")
    cfg, api = api_client(plan)
    if not (plan / "ca/ca.key").is_file():
        raise ValueError("the original private fleet plan is required")
    if code is None:
        code = getpass.getpass("Enrollment code from Servers (or unfinished server ID): ").strip()
    pending = plan / ".onboarding"
    pending.mkdir(mode=0o700, exist_ok=True)
    if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", code) and (pending / code / "join.json").is_file():
        record = load(pending / code / "join.json")
    else:
        if not re.fullmatch(r"[0-9a-f]{64}", code):
            raise ValueError("invalid enrollment code")
        ticket = api("/v1/onboarding/inspect", {"code": code})
        name, address, target = identity(ticket["id"]), host(ticket["tunnel_host"]), ssh_target(ticket["ssh"])
        directory = pending / name
        if directory.exists():
            record = load(directory / "join.json")
            if (record["node"]["ssh"], record["address"]) != (target, address):
                raise ValueError("unfinished enrollment has different server details")
            record["code"] = code
            write(directory / "join.json", record)
        else:
            if (plan / name).exists() or any(n["id"] == name or n["ssh"] == target for n in cfg["hosts"]):
                raise ValueError("server already exists in the private fleet")
            directory.mkdir(mode=0o700)
            record = {
                "code": code, "address": address,
                "node": {"id": name, "ssh": target, "roles": ["agent", "probe"]},
                "agent_token": secrets.token_hex(32), "probe_token": secrets.token_hex(32),
            }
            write(directory / "join.json", record)
    node = record["node"]
    ensure_ssh_access([node])
    architecture = ssh_architectures([node])[node["id"]]
    write(output, {"id": node["id"], "architecture": architecture})


def management_health(target, url, ca, relay=None):
    parsed = urllib.parse.urlsplit(url)
    hostname, panel_port = host(parsed.hostname), port(parsed.port or 443)
    script = """
import base64, http.client, socket, ssl, sys
name, address, port, ca = sys.argv[1:]
context = ssl.create_default_context()
context.load_verify_locations(cadata=base64.b64decode(ca).decode())
with socket.create_connection((address, int(port)), timeout=8) as raw:
    with context.wrap_socket(raw, server_hostname=name) as tls:
        tls.sendall(("GET /healthz HTTP/1.1\\r\\nHost: " + name + "\\r\\nConnection: close\\r\\n\\r\\n").encode())
        response = http.client.HTTPResponse(tls)
        response.begin()
        if response.status != 204:
            raise RuntimeError("Controller health check failed")
"""
    args = ["python3", "-c", script, hostname, "127.0.0.1" if relay else hostname,
            str(relay or panel_port), base64.b64encode(ca.read_bytes()).decode()]
    return subprocess.run(["ssh", *ssh_flags(target), target, shlex.join(args)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def check_loopback_relay(target, relay):
    listeners = run("ssh", *ssh_flags(target), target,
                    "ss -H -ltn " + shlex.quote(f"( sport = :{relay} )"), capture=True)
    addresses = [line.split()[3] for line in listeners.splitlines() if len(line.split()) >= 5]
    return addresses == [f"127.0.0.1:{relay}"]


def management_link(node, url, ca, relay):
    """Establish a persistent, loopback-only SSH reverse forward with verified TLS."""
    target, name = ssh_target(node["ssh"]), identity(node["id"])
    parsed = urllib.parse.urlsplit(url)
    panel_host, panel_port = host(parsed.hostname), port(parsed.port or 443)
    unit = "wildcontrol-management-link-" + name + ".service"
    unit_path = pathlib.Path("/etc/systemd/system") / unit
    args = ["/usr/bin/ssh", "-NT", *ssh_flags(target), "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3",
            "-R", f"127.0.0.1:{relay}:{panel_host}:{panel_port}", target]
    description = f"""[Unit]
Description=WildControl management link to {name}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart={" ".join(args)}
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""
    if unit_path.exists() and unit_path.read_text() != description:
        raise RuntimeError(f"existing management link differs: {unit}")
    if not unit_path.exists():
        # Test forwarding before installing a persistent process. SSH host keys
        # are checked, and any wildcard/GatewayPorts exposure aborts the setup.
        with tempfile.TemporaryFile() as errors, subprocess.Popen(
            args, stdout=subprocess.DEVNULL, stderr=errors if CAPTURE_SSH_ERRORS else subprocess.DEVNULL,
            env=dict(os.environ, LC_ALL="C") if CAPTURE_SSH_ERRORS else None,
        ) as link:
            def link_ready():
                if link.poll() is not None:
                    errors.seek(0)
                    raise subprocess.CalledProcessError(link.returncode, args, stderr=errors.read(8192))
                return check_loopback_relay(target, relay) and management_health(target, url, ca, relay)
            try:
                wait_for(link_ready, "verified loopback management link", 35)
            finally:
                link.terminate()
                link.wait(timeout=10)
        with unit_path.open("x") as file:
            file.write(description)
        unit_path.chmod(0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", unit)
    try:
        wait_for(lambda: check_loopback_relay(target, relay) and management_health(target, url, ca, relay),
                 "persistent verified management link", 40)
    except Exception:
        run("systemctl", "disable", "--now", unit)
        raise


def enrollment_deploy(plan, selection, archive):
    cfg, api = api_client(plan)
    selected = load(selection)
    name = identity(selected["id"])
    directory = plan / ".onboarding" / name
    record = load(directory / "join.json")
    node, address = record["node"], host(record["address"])
    target = ssh_target(node["ssh"])
    architecture, digest = archive_metadata(archive)
    if architecture != selected["architecture"]:
        raise ValueError("incorrect archive architecture")
    flags = ssh_flags(target)
    run("ssh", *flags, target, remote_prerequisites_command(True))
    run("ssh", *flags, target, "if ! command -v ss >/dev/null || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then "
        'if [ "$(id -u)" -eq 0 ]; then elevation=""; else elevation="sudo -n"; fi; '
        "$elevation apt-get update -o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 && "
        "$elevation apt-get install -y --no-install-recommends -o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 ca-certificates iproute2; fi")
    # The primary fleet URL is preserved for direct connections. A fallback
    # transport still authenticates the original Controller certificate.
    url = cfg["controllers"][0]
    ca = plan / "ca/ca.crt"
    parsed = urllib.parse.urlsplit(url)
    panel_host = host(parsed.hostname)
    if "relay" not in record:
        if management_health(target, url, ca):
            record["relay"] = 0
        else:
            print("Direct HTTPS failed; testing a private reverse SSH management link.", flush=True)
            for candidate in range(49152, 49168):
                present = run("ssh", *flags, target, "ss -H -ltn " + shlex.quote(f"( sport = :{candidate} )"), capture=True)
                if not present:
                    record["relay"] = candidate
                    break
            else:
                raise RuntimeError("no free loopback port for the management link")
        write(directory / "join.json", record)
    relay = record["relay"]
    agent_url = url
    if relay:
        management_link(node, url, ca, relay)
        try:
            ipaddress.IPv4Address(panel_host)
            agent_url = f"https://127.0.0.1:{relay}"
        except ValueError:
            agent_url = f"https://{panel_host}:{relay}"
    profile_dir = directory / "profile"
    if not profile_dir.exists():
        with tempfile.TemporaryDirectory(dir=directory, prefix="profile-") as tmp:
            staged = pathlib.Path(tmp) / "profile"
            staged.mkdir(mode=0o700)
            shutil.copyfile(ca, staged / "fleet-ca.crt")
            cert(staged, "engine", address, plan / "ca")
            cert(staged, "probe", address, plan / "ca")
            write(staged / "profile.json", {"id": name, "cluster": cfg["cluster"], "roles": node["roles"],
                  "vrrp": [], "controller_url": agent_url,
                  **({"managed_ssh_authorization": managed_ssh_authorization(target)} if MANAGED_SSH.fullmatch(target) else {}),
                  **({"management_hostname": panel_host} if relay and agent_url.startswith("https://" + panel_host + ":") else {})})
            agent = {"id": name, "token": record["agent_token"], "managed_root": "/var/lib/wildcontrol-agent/instances",
                     "engine_binaries": {e: f"{BIN}/{e}" for e in ENGINES}, "instances": [], "sync_interval_seconds": 2,
                     "health_listen": "127.0.0.1:26000"}
            if cfg.get("database_user"):
                agent.update(controllers=[agent_url] if relay else cfg["controllers"], controller_cluster=cfg["cluster"])
            else:
                agent["controller"] = agent_url
            write(staged / "agent.json", agent)
            write(staged / "probe-server.json", {"listen": "127.0.0.1:25100", "certificate": str(ETC / "probe.crt"),
                  "key": str(ETC / "probe.key"), "token": record["probe_token"]})
            staged.rename(profile_dir)
    profile = {"tunnel_host": address, "probe_port": 25100, "probe_token": record["probe_token"]}
    if relay:
        profile["reserved_ports"] = [relay]
    api("/v1/onboarding/claim", {"id": name, "code": record["code"], "agent_token": record["agent_token"], "profile": profile})
    transfer_profile(node, profile_dir, archive, digest, True, upload_record=directory / "join.json")
    wait_for(lambda: any(n["id"] == name and n["online"] and n.get("probe_configured") for n in api("/v1/nodes")),
             f"{name} Agent heartbeat and probe configuration")
    # Preserve the generated credentials for clean, repeatable fleet management.
    if not (plan / name).exists():
        shutil.copytree(profile_dir, plan / name)
    if not any(n["id"] == name for n in cfg["hosts"]):
        cfg["hosts"].append(node)
        temp = plan / ".fleet.json.tmp"
        write(temp, cfg)
        temp.replace(plan / "fleet.json")
    shutil.rmtree(directory)
    if not any(directory.parent.iterdir()):
        directory.parent.rmdir()
    print(f"Server {name} is online and ready for tunnel configuration.")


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
    ordered = sorted(cfg["hosts"], key=lambda n: 0 if "controller" in n["roles"] else 1)
    host_artifacts = {}
    # Preflight all SSH targets and privileges before installing on any host.
    for name, selected in ssh_architectures(ordered).items():
        if selected not in artifacts:
            raise ValueError(f"no matching deployment archive for {name}")
        host_artifacts[name] = artifacts[selected]
    # Bootstrap transfer and Python prerequisites only after every SSH target
    # has passed identity, privilege, and architecture preflight.
    for n in ordered:
        print(f"Checking prerequisites on {n['id']}...", flush=True)
        run("ssh", *ssh_flags(n["ssh"]), n["ssh"], remote_prerequisites_command(dependencies))
    if schema_admin:
        initialize_schema(schema_admin, cfg.get("database_user", ""))
    for n in ordered:
        print(f"Transferring and installing on {n['id']}...", flush=True)
        archive, digest = host_artifacts[n["id"]]
        transfer_profile(n, plan / identity(n["id"]), archive, digest, dependencies)
    provision(plan)
    configure_panel_enrollment(plan, archives)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    q = sub.add_parser("plan")
    q.add_argument("inventory", type=pathlib.Path)
    q.add_argument("output", type=pathlib.Path)
    q = sub.add_parser("easy-plan")
    q.add_argument("plan", type=pathlib.Path)
    q = sub.add_parser("architectures")
    q.add_argument("plan", type=pathlib.Path)
    q = sub.add_parser("enrollment-prepare")
    q.add_argument("plan", type=pathlib.Path)
    q.add_argument("output", type=pathlib.Path)
    q = sub.add_parser("enrollment-deploy")
    q.add_argument("plan", type=pathlib.Path)
    q.add_argument("selection", type=pathlib.Path)
    q.add_argument("archive", type=pathlib.Path)
    q = sub.add_parser("enrollment-service")
    q.add_argument("plan", type=pathlib.Path)
    q.add_argument("archive", type=pathlib.Path)
    q.add_argument("--extra-archive", type=pathlib.Path, action="append", default=[])
    q = sub.add_parser("apply")
    q.add_argument("profile", type=pathlib.Path)
    q.add_argument("--dependencies", action="store_true")
    sub.add_parser("upgrade-local")
    q = sub.add_parser("upgrade")
    q.add_argument("plan", type=pathlib.Path)
    q.add_argument("archive", type=pathlib.Path)
    q.add_argument("--extra-archive", type=pathlib.Path, action="append", default=[])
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
    elif args.command == "easy-plan":
        easy_plan(args.plan.resolve())
    elif args.command == "enrollment-prepare":
        with fleet_lock(args.plan.resolve()):
            enrollment_prepare(args.plan.resolve(), args.output)
    elif args.command == "enrollment-deploy":
        with fleet_lock(args.plan.resolve()):
            enrollment_deploy(args.plan.resolve(), args.selection, args.archive.resolve())
    elif args.command == "enrollment-service":
        with fleet_lock(args.plan.resolve()):
            configure_panel_enrollment(args.plan.resolve(), [args.archive, *args.extra_archive])
    elif args.command == "architectures":
        for arch in sorted(
            set(ssh_architectures(load(args.plan / "fleet.json")["hosts"]).values())
        ):
            print(arch)
    elif args.command == "apply":
        apply(args.profile, args.dependencies)
    elif args.command == "upgrade-local":
        upgrade_local()
    elif args.command == "upgrade":
        with fleet_lock(args.plan.resolve()):
            upgrade_fleet(args.plan.resolve(), [args.archive, *args.extra_archive])
    elif args.command == "deploy":
        with fleet_lock(args.plan.resolve()):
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
        with fleet_lock(args.plan_dir.resolve()):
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
