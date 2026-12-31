#!/usr/bin/env python3
"""Move a standalone WildControl Controller and reconnect its existing Agents."""

import argparse
import contextlib
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
import pathlib
import pwd
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.parse


ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("wildcontrol_setup", ROOT / "scripts/setup-v4.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)

ETC = setup.ETC
CONTROLLER = ETC / "controller.json"
STATE_DIR = pathlib.Path("/var/lib/wildcontrol-controller")
STATE = STATE_DIR / "state.json"
MIGRATION = ETC / "controller-migration.json"
SERVICE = "wildcontrol-controller.service"
ARCHIVE_LIMIT = 128 << 20
TOPOLOGY_KEYS = ("jobs", "tunnels", "services", "entry_groups", "enrolled", "enrolled_profiles",
                 "profile_edits", "revoked", "detached", "cleaned_static_nodes", "removals", "node_cleanups")


def topology_fingerprint(config, state):
    source = [config, {key: state.get(key) for key in TOPOLOGY_KEYS}]
    return hashlib.sha256(json.dumps(source, sort_keys=True).encode()).hexdigest()


def private_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError(f"expected root-private regular file: {path}")
    return path


def archive_member(path):
    info = path.lstat()
    if info.st_uid != 0 or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise ValueError(f"backup requires root-owned regular files and directories: {path}")


def backup_filter(member):
    if not (member.isfile() or member.isdir()) or member.uid != 0:
        raise ValueError(f"unexpected backup member: {member.name}")
    member.mode = 0o700 if member.isdir() else 0o600
    return member


def read_standalone(config, state):
    if config.get("database"):
        raise ValueError("this migration requires a standalone Controller with file-backed state")
    if not isinstance(state.get("jobs"), dict) or not isinstance(state.get("tunnels"), dict):
        raise ValueError("invalid Controller state")
    if (state.get("removals") or state.get("node_cleanups")
            or any(job.get("state") == "pending" for job in state["jobs"].values())
            or any(t.get("current_job") or t.get("edit_settings") for t in state["tunnels"].values())
            or any(group.get("removing") for group in state.get("entry_groups", {}).values())
            or any(port.get("state") == "provisioning" for service in state.get("services", {}).values()
                   for port in service.get("ports", []))):
        raise ValueError("finish changes, removals and deployments before migrating")


def active_tokens(config, state, fleet):
    tokens = {**config.get("nodes", {}), **state.get("enrolled", {})}
    for group in ("revoked", "detached", "cleaned_static_nodes"):
        for node, excluded in state.get(group, {}).items():
            if excluded:
                tokens.pop(node, None)
    managed = {node["id"] for node in fleet["hosts"] if "agent" in node["roles"]}
    if tokens.keys() - managed:
        raise ValueError("private plan is missing one or more active Agents")
    return tokens


def read_source(plan):
    archive_member(plan)
    config = setup.load(CONTROLLER)
    fleet = setup.load(private_file(plan / "fleet.json"))
    if len(fleet.get("controllers", [])) != 1 or fleet.get("database_user"):
        raise ValueError("source must have exactly one standalone Controller")
    if not hmac.compare_digest(config["admin_token"], fleet["admin_token"]):
        raise ValueError("private plan belongs to a different Controller")
    state_path = pathlib.Path(config["state_file"])
    if not state_path.is_absolute() or state_path.is_symlink():
        raise ValueError("invalid Controller state path")
    state = setup.load(state_path) if state_path.exists() else {"jobs": {}, "tunnels": {}}
    read_standalone(config, state)
    active_tokens(config, state, fleet)
    return config, state


def backup(args):
    setup.require_commands("gpg")
    plan = args.plan.resolve(strict=True)
    output = args.output.absolute()
    if output.is_relative_to(plan):
        raise ValueError("put the encrypted backup outside the private fleet plan")
    with setup.fleet_lock(plan), tempfile.TemporaryDirectory(prefix="wildcontrol-backup-") as tmp:
        directory = pathlib.Path(tmp)
        config, state = read_source(plan)
        _, api = setup.api_client(plan)
        routes = [[node["id"], route["id"]] for node in api("/v1/nodes") if node["online"]
                  for route in node.get("routes", []) if route.get("ready")]
        setup.write(directory / "controller.json", config)
        setup.write(directory / "state.json", state)
        setup.write(directory / "snapshot.json", {"ready_routes": routes})
        pack = directory / "migration.tar"
        with tarfile.open(pack, "w") as archive:
            for name, path in (("controller.json", directory / "controller.json"), ("state.json", directory / "state.json"),
                               ("snapshot.json", directory / "snapshot.json"),
                               ("plan", plan), ("ssh", setup.MANAGED_SSH_DIR)):
                if path.exists():
                    archive.add(path, arcname=name, filter=backup_filter)
        if pack.stat().st_size > ARCHIVE_LIMIT:
            raise ValueError("migration archive exceeds 128 MiB")
        with output.open("xb") as destination:
            try:
                subprocess.run(["gpg", "--symmetric", "--cipher-algo", "AES256", "--output", "-", str(pack)],
                               stdout=destination, check=True)
            except BaseException:
                output.unlink()
                raise
    print("Encrypted Controller migration backup created.")


def unpack(backup_path, directory):
    with subprocess.Popen(["gpg", "--no-auto-key-retrieve", "--decrypt", str(backup_path.resolve(strict=True))],
                          stdout=subprocess.PIPE) as gpg:
        pack = directory / "migration.tar"
        with pack.open("xb") as output:
            remaining = ARCHIVE_LIMIT
            while chunk := gpg.stdout.read(65536):
                remaining -= len(chunk)
                if remaining < 0:
                    gpg.kill()
                    raise ValueError("decrypted migration archive exceeds 128 MiB")
                output.write(chunk)
        if gpg.wait():
            raise ValueError("backup authentication or decryption failed")
    extracted = directory / "data"
    extracted.mkdir(mode=0o700)
    with tarfile.open(pack, "r:") as archive:
        names = set()
        for member in archive:
            relative = pathlib.PurePosixPath(member.name)
            if (relative.is_absolute() or ".." in relative.parts or not relative.parts
                    or not (member.isfile() or member.isdir()) or relative in names
                    or relative.parts[0] not in {"controller.json", "state.json", "snapshot.json", "plan", "ssh"}):
                raise ValueError("invalid migration archive member")
            names.add(relative)
            path = extracted.joinpath(*relative.parts)
            if member.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
            else:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with archive.extractfile(member) as source, path.open("xb") as destination:
                    shutil.copyfileobj(source, destination)
    return extracted


def rebase_fleet(fleet, url, host, target):
    source_nodes = [node for node in fleet["hosts"] if "controller" in node["roles"]]
    if len(source_nodes) != 1 or any(node["id"] == host for node in fleet["hosts"]):
        raise ValueError("expected a single source Controller and a new destination node ID")
    source = source_nodes[0]
    source_target = setup.ssh_target(source["ssh"])
    for node in fleet["hosts"]:
        node["roles"] = [role for role in node["roles"] if role != "controller"]
    fleet["hosts"] = [node for node in fleet["hosts"] if node["roles"]]
    fleet["hosts"].append({"id": host, "ssh": target, "roles": ["controller"]})
    fleet["controllers"] = [url]
    return source["id"], source_target


def installed_relays(plan, fleet, old_url):
    relays = {}
    for node in fleet["hosts"]:
        agent = plan / setup.identity(node["id"]) / "agent.json"
        if "agent" not in node["roles"] or not agent.exists():
            continue
        endpoint = setup.load(agent).get("controller", old_url)
        port = urllib.parse.urlsplit(endpoint).port
        if endpoint != old_url and port is not None and 49152 <= port < 49168:
            relays[node["id"]] = port
    return relays


def rebase_plan(plan, fleet, config, old_id, dest_id, domain, port, email, webroot):
    active_ids = {node["id"] for node in fleet["hosts"]}
    for node in fleet["hosts"]:
        profile = plan / node["id"] / "profile.json"
        agent = profile.with_name("agent.json")
        if profile.exists():
            details = setup.load(profile)
            details.update(roles=node["roles"], controller_url=fleet["controllers"][0])
            details.pop("management_hostname", None)
            details.pop("acme", None)
            setup.write(profile, details)
        if agent.exists():
            details = setup.load(agent)
            details["controller"] = fleet["controllers"][0]
            setup.write(agent, details)
    if old_id not in active_ids and (plan / old_id).is_dir():
        shutil.rmtree(plan / old_id)
    old_config = plan / old_id / "controller.json"
    old_config.unlink(missing_ok=True)
    dest = plan / dest_id
    dest.mkdir(mode=0o700)
    issuance = {"domain": domain, "email": email}
    if webroot:
        issuance["webroot"] = webroot
    setup.write(dest / "profile.json", {"id": dest_id, "cluster": fleet["cluster"],
                                      "roles": ["controller"], "controller_url": fleet["controllers"][0],
                                      "acme": issuance})
    setup.write(dest / "controller.json", config)
    inventory_path = plan / "inventory.json"
    if inventory_path.exists():
        inventory = setup.load(inventory_path)
        for node in inventory["hosts"]:
            if node["id"] == old_id:
                node["roles"] = [role for role in node["roles"] if role != "controller"]
        inventory["hosts"] = [node for node in inventory["hosts"] if node["roles"]]
        inventory["hosts"].append({**fleet["hosts"][-1], "address": domain})
        inventory.update(controller_port=port, panel_domain=domain, panel_email=email)
        inventory.pop("panel_acme_webroot", None)
        if webroot:
            inventory["panel_acme_webroot"] = webroot
        fleet["inventory_hash"] = hashlib.sha256(
            json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        setup.write(inventory_path, inventory)
    setup.write(plan / "fleet.json", fleet)


def install_private_tree(source, destination):
    if destination.exists() or destination.is_symlink():
        raise ValueError(f"destination already exists: {destination}")
    for path in [source, *source.rglob("*")]:
        archive_member(path)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".wildcontrol-migration-") as tmp:
        private_tree = pathlib.Path(tmp) / "data"
        shutil.copytree(source, private_tree)
        for path in [private_tree, *private_tree.rglob("*")]:
            path.chmod(0o700 if path.is_dir() else 0o600)
        private_tree.rename(destination)


def restore(args):
    setup.require_commands("gpg", "certbot", "openssl")
    domain = setup.panel_domain(args.domain)
    email = setup.acme_email(args.email)
    port = setup.port(args.port)
    if port == 80:
        raise ValueError("HTTP-01 requires the challenge listener on TCP 80")
    webroot = setup.acme_webroot(args.webroot) if args.webroot else None
    url = f"https://{domain}:{port}"
    plan = args.plan.absolute()
    if not plan.parent.is_dir():
        raise ValueError("create the destination plan's parent directory")
    if any(path.exists() or path.is_symlink() for path in (CONTROLLER, STATE_DIR, MIGRATION, plan, setup.MANAGED_SSH_DIR)):
        raise ValueError("restore requires a clean Controller destination")
    installer = ROOT / "scripts/install-v4-service.sh"
    with tempfile.TemporaryDirectory(prefix="wildcontrol-restore-") as tmp, contextlib.ExitStack() as rollback:
        data = unpack(args.backup, pathlib.Path(tmp))
        config, state = setup.load(data / "controller.json"), setup.load(data / "state.json")
        read_standalone(config, state)
        fingerprint = topology_fingerprint(config, state)
        ready_routes = setup.load(data / "snapshot.json")["ready_routes"]
        restored_plan = data / "plan"
        fleet = setup.load(restored_plan / "fleet.json")
        if not hmac.compare_digest(config["admin_token"], fleet["admin_token"]):
            raise ValueError("backup has inconsistent Controller and plan credentials")
        active_tokens(config, state, fleet)
        old_url, = fleet["controllers"]
        relays = installed_relays(restored_plan, fleet, old_url)
        dest_id, dest_ssh = setup.identity(args.id), setup.ssh_target(args.ssh)
        old_id, source_ssh = rebase_fleet(fleet, url, dest_id, dest_ssh)
        if dest_ssh == source_ssh or url == old_url:
            raise ValueError("destination must be a different server and endpoint")
        state.pop("onboarding", None)
        state.pop("nodes", None)
        state.pop("metrics", None)

        # Keep the destination fenced until cutover; the old Controller is active.
        setup.run("bash", installer, "--prepare", "controller")
        setup.run("bash", ROOT / "scripts/install-panel-certificate.sh", domain,
                  email, "wildcontrol-" + setup.identity(fleet["cluster"]),
                  *([webroot] if webroot else []))
        config.update(listen=f"0.0.0.0:{port}", certificate=str(ETC / "controller-acme.pem"),
                      key=str(ETC / "controller-acme.pem"), state_file=str(STATE))
        rebase_plan(restored_plan, fleet, config, old_id, dest_id, domain, port, email, webroot)
        account = pwd.getpwnam("wildcontrol-controller")
        STATE_DIR.mkdir(mode=0o700)
        rollback.callback(shutil.rmtree, STATE_DIR)
        os.chown(STATE_DIR, account.pw_uid, account.pw_gid)
        setup.write(STATE, state)
        os.chown(STATE, account.pw_uid, account.pw_gid)
        setup.write(CONTROLLER, config)
        rollback.callback(CONTROLLER.unlink, missing_ok=True)
        setup.run("bash", installer, "controller", ROOT / "bin")
        install_private_tree(restored_plan, plan)
        rollback.callback(shutil.rmtree, plan)
        setup.run("install", "-m", "0644", plan / "ca/ca.crt", ETC / "fleet-ca.crt")
        if (data / "ssh").is_dir():
            install_private_tree(data / "ssh", setup.MANAGED_SSH_DIR)
            rollback.callback(shutil.rmtree, setup.MANAGED_SSH_DIR)
        setup.write(MIGRATION, {"plan": str(plan), "source": source_ssh,
                                "url": url, "relays": relays, "fingerprint": fingerprint, "ready_routes": ready_routes})
        rollback.pop_all()
    print(f"Controller staged for {url}. Run cutover to activate it and reconnect the Agents.")


AGENT_CUTOVER = r"""
import hmac, http.client, json, os, pathlib, socket, ssl, subprocess, sys, tempfile, urllib.parse
request = json.load(sys.stdin)
path = pathlib.Path('/etc/wildcontrol/agent.json')
if path.is_symlink() or not path.is_file() or path.stat().st_uid != 0:
    raise SystemExit('invalid Agent configuration')
original = path.read_bytes()
config = json.loads(original)
if config['id'] != request['id'] or not hmac.compare_digest(config['token'], request['token']):
    raise SystemExit('remote node identity differs from backup')
if config.get('controller_cluster') or config.get('controllers'):
    raise SystemExit('this migration requires a standalone Agent configuration')
endpoint = urllib.parse.urlsplit(request['url'])
relay = request.get('relay')
address = '127.0.0.1' if relay else endpoint.hostname
with socket.create_connection((address, relay or endpoint.port), timeout=10) as raw:
    with ssl.create_default_context().wrap_socket(raw, server_hostname=endpoint.hostname) as tls:
        tls.sendall(f'GET /healthz HTTP/1.1\r\nHost: {endpoint.netloc}\r\nConnection: close\r\n\r\n'.encode())
        response = http.client.HTTPResponse(tls)
        response.begin()
        if response.status != 204:
            raise SystemExit('invalid replacement Controller health response')
new_url = f'https://{endpoint.hostname}:{relay}' if relay else request['url']
if not request['apply'] or config['controller'] == new_url:
    raise SystemExit(0)
config['controller'] = new_url
hosts = path.with_name('management-hosts')
drop = pathlib.Path('/etc/systemd/system/wildcontrol-agent.service.d/60-management-hosts.conf')
setting = b'[Service]\nBindReadOnlyPaths=/etc/wildcontrol/management-hosts:/etc/hosts\n'
def publish(destination, data, mode, owner, group):
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
        staged = pathlib.Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchown(handle.fileno(), owner, group)
            os.fchmod(handle.fileno(), mode)
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
info = path.stat()
if relay and (hosts.is_symlink() or drop.is_symlink() or (drop.exists() and drop.read_bytes() != setting)):
    raise SystemExit('existing management hosts configuration must be inspected')
old_hosts = hosts.read_bytes() if relay and hosts.exists() else None
had_drop = relay and drop.exists()
try:
    if relay:
        drop.parent.mkdir(mode=0o755, exist_ok=True)
        scoped = f'127.0.0.1 {endpoint.hostname}\n'.encode() + pathlib.Path('/etc/hosts').read_bytes()
        publish(hosts, scoped, 0o644, 0, 0)
        publish(drop, setting, 0o644, 0, 0)
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    publish(path, (json.dumps(config, indent=2) + '\n').encode(), info.st_mode & 0o777, info.st_uid, info.st_gid)
    subprocess.run(['systemctl', 'restart', 'wildcontrol-agent'], check=True)
except (OSError, subprocess.CalledProcessError):
    publish(path, original, info.st_mode & 0o777, info.st_uid, info.st_gid)
    if relay:
        if old_hosts is None:
            hosts.unlink(missing_ok=True)
        else:
            publish(hosts, old_hosts, 0o644, 0, 0)
        if not had_drop:
            drop.unlink(missing_ok=True)
        subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'restart', 'wildcontrol-agent'], check=True)
    raise
"""


FENCE_SOURCE = r"""
import hashlib, hmac, json, pathlib, subprocess, sys
request = json.load(sys.stdin)
controller = 'wildcontrol-controller.service'
enrollment = 'wildcontrol-enrollment.service'
run = subprocess.run
if run(['systemctl', 'is-active', '--quiet', 'wildcontrol-fleet-update.service']).returncode == 0:
    raise SystemExit('wait for the source fleet update to finish')

def verify():
    config = json.loads(pathlib.Path('/etc/wildcontrol/controller.json').read_bytes())
    path = pathlib.Path(config['state_file'])
    state = json.loads(path.read_bytes()) if path.exists() else {'jobs': {}, 'tunnels': {}}
    source = [config, {key: state.get(key) for key in request['keys']}]
    digest = hashlib.sha256(json.dumps(source, sort_keys=True).encode()).hexdigest()
    if not hmac.compare_digest(digest, request['fingerprint']):
        raise ValueError('source configuration changed since backup; create a fresh migration backup')

verify()
units = [enrollment, controller, *('wildcontrol-management-link-' + node + '.service' for node in request['relays'])]
active = [unit for unit in units
          if run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0]
try:
    if active:
        run(['systemctl', 'stop', *active], check=True)
    verify()
    run(['systemctl', 'disable', *dict.fromkeys([controller, *active])], check=True)
except BaseException:
    if active:
        run(['systemctl', 'enable', '--now', *active], check=True)
    raise
print(json.dumps(active))
"""


def remote(target, command, **kwargs):
    elevation = 'if [ "$(id -u)" -eq 0 ]; then exec {0}; else exec sudo -n {0}; fi'
    return subprocess.run(["ssh", *setup.ssh_flags(target), "-o", "StrictHostKeyChecking=yes",
                           target, elevation.format(shlex.join(command))], check=True, timeout=90, **kwargs)


def cutover(args):
    migration = setup.load(private_file(MIGRATION))
    plan = pathlib.Path(migration["plan"])
    fleet = setup.load(plan / "fleet.json")
    url = migration["url"]
    source = setup.ssh_target(migration["source"])
    tokens = active_tokens(setup.load(CONTROLLER), setup.load(STATE), fleet)
    targets = {node["id"]: setup.ssh_target(node["ssh"]) for node in fleet["hosts"] if node["id"] in tokens}
    if migration.get("complete"):
        raise ValueError("this migration has already completed")
    architectures = [setup.archive_metadata(bundle)[0] for bundle in args.bundles]
    if len(set(architectures)) != len(architectures):
        raise ValueError("provide one verified installer bundle per architecture")
    if not migration.get("fenced"):
        services = []
        if not args.source_fenced:
            stopped = remote(source, ["python3", "-c", FENCE_SOURCE], input=json.dumps(
                {"keys": TOPOLOGY_KEYS, "fingerprint": migration["fingerprint"],
                 "relays": [setup.identity(node) for node in migration["relays"]]}), text=True, stdout=subprocess.PIPE)
            services = json.loads(stopped.stdout)
        migration["fenced"] = True
        migration["source_services"] = services
        setup.write(MIGRATION, migration)

    def change_agent(node, apply, relay=None):
        remote(targets[node], ["python3", "-c", AGENT_CUTOVER],
               input=json.dumps({"id": node, "token": tokens[node], "url": url, "apply": apply, "relay": relay}), text=True)

    _, api = setup.api_client(plan)
    relayed = {}
    try:
        setup.run("systemctl", "enable", "--now", SERVICE)
        setup.wait_for(lambda: api("/v1/nodes") is not None, "replacement Controller API", 60)
        for node in targets:
            print(f"Checking new Controller connectivity from {node}...", flush=True)
            relay = migration["relays"].get(node)
            if relay is not None:
                relayed[node] = relay
                setup.management_link({"id": node, "ssh": targets[node]}, url, plan / "ca/ca.crt", relay)
            change_agent(node, False, relay)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        if not migration.get("switch_started") and migration["source_services"]:
            for node in relayed:
                subprocess.run(["systemctl", "disable", "--now", f"wildcontrol-management-link-{node}.service"], check=False)
            setup.run("systemctl", "disable", "--now", SERVICE)
            remote(source, ["systemctl", "enable", "--now", *migration["source_services"]])
            migration["fenced"] = False
            setup.write(MIGRATION, migration)
        raise
    migration["switch_started"] = True
    setup.write(MIGRATION, migration)
    for node in targets:
        print(f"Reconnecting {node}...", flush=True)
        change_agent(node, True, relayed.get(node))
        setup.wait_for(lambda: any(n["id"] == node and n["online"] for n in api("/v1/nodes")),
                       f"Agent report from {node}", 90)
    expected_routes = {tuple(route) for route in migration["ready_routes"]}
    setup.wait_for(lambda: expected_routes <= {(node["id"], route["id"]) for node in api("/v1/nodes") if node["online"]
                   for route in node.get("routes", []) if route.get("ready")}, "previously ready routes", 120)
    with setup.fleet_lock(plan):
        hostname = urllib.parse.urlsplit(url).hostname
        for node, relay in relayed.items():
            profile = plan / node / "profile.json"
            agent = profile.with_name("agent.json")
            details = setup.load(profile)
            details.update(controller_url=f"https://{hostname}:{relay}", management_hostname=hostname)
            setup.write(profile, details)
            details = setup.load(agent)
            details["controller"] = f"https://{hostname}:{relay}"
            setup.write(agent, details)
        setup.configure_panel_enrollment(plan, args.bundles)
    migration["complete"] = True
    setup.write(MIGRATION, migration)
    print(f"Controller migration verified: {len(targets)} Agents online at {url}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--plan", type=pathlib.Path, required=True)
    b.add_argument("--output", type=pathlib.Path, required=True)
    r = sub.add_parser("restore")
    r.add_argument("backup", type=pathlib.Path)
    r.add_argument("--plan", type=pathlib.Path, required=True)
    r.add_argument("--domain", required=True)
    r.add_argument("--port", type=int, required=True)
    r.add_argument("--email", required=True)
    r.add_argument("--id", required=True)
    r.add_argument("--ssh", required=True)
    r.add_argument("--webroot")
    c = sub.add_parser("cutover")
    c.add_argument("--bundle", action="append", dest="bundles", type=pathlib.Path, required=True)
    c.add_argument("--source-fenced", action="store_true",
                   help="the original Controller was already isolated and cannot manage the fleet")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root")
    os.umask(0o077)
    setup.require_commands("systemctl")
    with pathlib.Path("/run/wildcontrol-controller-migration.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {"backup": backup, "restore": restore, "cutover": cutover}[args.command](args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # CalledProcessError contains the command, but the Agent token only
        # travels through standard input and is never included in arguments.
        raise SystemExit(str(error)) from None
