# V4 automated fleet deployment

`scripts/setup-v4.sh` is the installation entry point for a fleet of Debian or
Ubuntu Linux servers. It prepares a reusable private deployment plan, generates
per-host TLS certificates and role configurations, transfers the selected
architecture's verified archive over SSH, installs and starts the services,
provisions native tunnel pairs and route groups through the Controller, and
waits for authenticated path verification and HA readiness.

## Requirements

- An operator workstation with Bash, Python 3, OpenSSL, OpenSSH, curl, tar and a trusted
  copy of the V4 deployment archive and checksum. SSH host keys must already be
  verified, and each SSH target must allow key-based login as root or passwordless
  `sudo` for the installation. Targets must run Debian or Ubuntu with systemd
  and access to their configured apt package repositories.
- A working management network and the service-specific addresses/ports in the
  inventory. For HA controllers, provision one fenced, synchronous PostgreSQL
  cluster with its TLS CA, database and least-privilege application login. The
  installer can initialize the state schema and grants through an explicit DBA
  connection, while PostgreSQL promotion and fencing remain the responsibility
  of the database infrastructure. See [V4 HA](V4-HA.md).
- For VRRP, all entry peers must share a suitable private IPv4 network, with
  the expected source addresses, compatible provider networking and firewall
  rules permitting only the intended unicast VRRP peers. The script validates
  the topology and installs a dedicated Keepalived service. For cross-site
  entries use the infrastructure's redundant TCP/UDP load balancer or fenced
  floating address. The `lb` role optionally provisions an HTTPS management
  load balancer with verified backend TLS. A single LB is one fault domain.

## Prepare and deploy

### Easy installation and panel-first configuration

On a Linux management workstation or server that can connect to the target
servers over SSH, run:

```sh
curl -4 -fL --connect-timeout 15 --max-time 60 -o /tmp/wild-install.sh https://github.com/infowild/WildPaqet-Tunnel/releases/download/core-v4.5.0-rc.5/easy-install-v4.sh && WILDPAQET_IPV4_ONLY=1 bash /tmp/wild-install.sh
```

The wizard asks for the first server's IP or DNS name, SSH login, node name,
web panel HTTPS port and optional public panel domain. For a public domain it also asks for the Let's Encrypt account
email and obtains a trusted certificate with Certbot using HTTP-01 on TCP 80.
The panel keeps the selected HTTPS port. Point public DNS to the Controller and
permit inbound TCP 80 for issuance and renewal. If Caddy or another web server
already handles port 80, serve `/.well-known/acme-challenge/` from an existing
webroot and enter that directory in the installer (or set
`panel_acme_webroot` in the inventory). The installer enables Certbot renewal
and installs a hook that loads each renewed certificate into WildControl.
TCP 80 serves the HTTP challenge and must be separate from the panel listener.
Permit inbound traffic on the selected HTTPS port for panel access.
The first server gets the Controller,
Agent and HTTPS probe roles. Other servers get Agent and probe roles. Each node
can be selected as entry or exit in the panel. If SSH keys have not been set up,
the wizard offers interactive `ssh-copy-id`; verify the host fingerprint with
your provider before accepting it. Root login or passwordless sudo is required.

The installer fetches a small setup archive before starting the wizard. It detects every server architecture, downloads the appropriate
public release assets, checks their hashes, verifies the included security-rebuilt
Rust engines, and installs the runtime packages, services, per-host TLS certificates
and private probe credentials. It creates no tunnel, route or public service
listener. The private reusable plan is saved in `./wildpaqet-fleet` by default.
Run the same command to resume installation using that plan. Pass a different
directory as the single script argument to install a different fleet. Downloads
show progress, have connection and low-speed timeouts, and resume from the
private cache at `~/.cache/wildpaqet/core-v4.5.0-rc.5` (or the directory set by
`WILDPAQET_DOWNLOAD_CACHE`). Set `WILDPAQET_IPV4_ONLY=1` to restrict the
installer's downloads to IPv4.

If the entry server has limited access to GitHub, run the wizard on a connected
management server and enter the entry server's SSH address first. All engine
downloads occur on the management server and the verified bundle is transferred
over SSH. Alternatively, prepare an offline directory on a connected Linux host:

```sh
WILDPAQET_IPV4_ONLY=1 bash /tmp/wild-install.sh --prepare-offline ./wild-v4-offline amd64
```

Use `arm64` or `both` if the target fleet requires those architectures. Copy
the whole directory to the management host and run `bash easy-install-v4.sh
--offline-dir .` from inside it. This mode uses the verified complete archives
without contacting GitHub. Target apt repositories must still be reachable
when system packages need installation.

### Add a server from the panel

Open **Servers → Install a server via SSH** on the Controller that shares the
original private fleet plan. Enter a unique server ID, its public tunnel
address, SSH host, port, user, and password or private key (with an optional
passphrase). The target account needs root or passwordless sudo.

Read the SSH host keys and enter the SHA256 fingerprint independently verified
with the server provider or a trusted host-key record. The installer pins that
key before authentication and checks the target privileges and available release
architecture before authorizing a dedicated key. It generates an Ed25519 management key for
future upgrades, retains it in root-private storage, and keeps submitted
credentials in memory during the SSH bootstrap. The local Unix socket accepts
requests only from the Controller account; installation jobs are serialized
with other fleet operations.

Select **Install and register server** and wait for the successful installation
status and the Agent heartbeat. The installer uses a verified cached archive
matching the target architecture. An interrupted installation can be retried
using the same server details. If bulk SSH transfer fails, a published release
can be downloaded directly on the destination and verified against GitHub's
release digest and the private bundle's binary manifest. Private profile files
can be transferred in verified, small SSH stdin segments when SCP is unreliable.
The target must have working authenticated SSH access and a usable route for
the release archive.

To remove an Agent server, first remove its dependent resources, then select
**Delete server**. The installer verifies the remote installation's ownership,
removes its V4 services and private files, revokes its dedicated SSH management
key and removes the corresponding Controller and Fleet records. Failed or
interrupted registrations can be removed from the installation jobs list. An
interrupted cleanup retains a private recovery record for retry, including the
option to supply the original verified SSH credentials if key login fails.
Emergency node revocation remains available for immediate credential disabling.
After revocation, remove any dependent listeners and select **Remove surviving
instance** in Tunnels if the surviving Agent still reports the orphaned tunnel.
Retry server cleanup after the surviving Agent reports that the instance is gone.
An abandoned profile with no dedicated SSH key or leftover upload can also be
removed if its original SSH target now hosts a different online Fleet node,
after verifying that node's private deployment identity. Its active services
are preserved.

Fleet installation and upgrade enable this service automatically when they run
on the original Controller host. For a manually upgraded Controller, enable it
from an extracted complete release using:

```sh
bash scripts/setup-v4.sh enrollment-service /root/wildpaqet-fleet /path/to/complete-release.tar.gz
```

Provide `--extra-archive` for another architecture when needed.

For deployments with the private plan on a separate management host, open
**Servers → Manual enrollment code**, enter the server ID, tunnel address and
configured SSH login or alias, then run on the original management host:

```sh
bash /tmp/wild-install.sh --add-server /root/wildpaqet-fleet
```

Paste the code at the private prompt. Codes expire after 30 minutes and are
consumed when the generated Agent credentials are registered. The installer
verifies SSH host keys, detects architecture, copies the verified package and
generates a dedicated Agent and probe configuration. New servers do not require
GitHub access. If direct HTTPS to the Controller fails, the installer verifies
a loopback-only reverse SSH link and persists it as a reconnecting systemd
service on the management host. The remote Agent validates the original
Controller certificate through a service-scoped hostname mapping. For an
interrupted setup, enter its server ID at the same prompt to resume. Offline
enrollment accepts `--add-server --offline-dir DIRECTORY PLAN`.

For an existing V4 installation, wait for pending operations to finish and
upgrade the fleet from the original management host:

```sh
bash /tmp/wild-install.sh --upgrade /root/wildpaqet-fleet
```

The installer replaces the verified binaries and starts the existing services.
After each host it waits for fresh Agent heartbeats and for the previously ready
service routes to recover before advancing to the next host. An activation
failure restores the previous binaries on the affected host. Engine restarts
can interrupt connections briefly.

### Upgrade from the panel

On the original Controller host that holds the private fleet plan, open
**Settings → Fleet updates** and select **Check for updates**. The panel checks
published V4 releases, including release candidates, from the official
WildPaqet-Tunnel repository. Confirm **Upgrade fleet** when the desired newer
release is shown.

The root updater verifies the release asset digests and SHA-256 manifests,
detects the architecture of each installed server, and uses the verified
release's fleet coordinator to upgrade Agents before Controllers. It preserves
service configuration and checks previously ready routes between hosts. A separate
systemd update service survives Controller and installer restarts, while its
status and result remain available in Settings. Existing SSH management
identities and the original private plan are used for the upgrade.

From RC21, both upgrade methods also refresh an active, recognized
`wildpanel-ui` Caddy overlay from the same deployment archive. The upgrade
checks the files served locally by the Controller and Caddy and keeps the
previous UI directory. The static update leaves the running Caddy service and
its redirect rules in place. Reload the page after the fleet upgrade completes.

While the update runs, mutations on the originating Controller and concurrent
server installations are blocked. If an update fails after partial activation,
check for the release again and retry the same upgrade. The original CLI
upgrade remains available on the fleet management host.

After the nodes are online:

1. If private CA mode was selected, import `wildpaqet-fleet/ca/ca.crt` into the management browser's trust store. A public Let's Encrypt domain uses normal browser trust.
2. Open the printed Controller HTTPS URL at the chosen port and connect using `admin_token`
   from the private `wildpaqet-fleet/fleet.json` file.
3. Open **Tunnels** and expand **Create tunnel using installed servers**. Choose the entry and exit,
   engine, carrier, connection port, pool, service destination and protocol.
   The Controller uses the installed profiles for peer addresses, certificates,
   authenticated probes and allocation of internal loopback ports.
   The tunnel address and TLS section supports a DNS override, SNI for supported
   carriers, and custom certificate/key paths for WildPaqet direct/H2 and
   WildBack WSS/WSSMux. Custom certificate files must be placed in
   `/etc/wildcontrol/tls/` on the listening server and be readable by
   `wildcontrol-agent`. Private CA files belong on the dialing server. The
   default fleet certificate uses the installed server identity.
   WildPaqet direct/H2 and WildBack WSS/WSSMux can issue a public certificate
   automatically. Enter the DNS name of the listening server in the tunnel
   form, or select Let's Encrypt and enter each listening server's DNS name
   in the service or standby form. The exit listens in direct mode and the
   entry listens in reverse mode. The Agent keeps a separate Certbot lineage
   per DNS name and renews it while a managed tunnel uses that name. WildPaqet
   picks up renewals at the next handshake and WildBack restarts the affected
   listener. Fleet mode uses the installed certificate identity.
   Automatic tunnel certificates need Certbot on the listening node and public
   TCP 80 for HTTP-01. The dependency installer adds Certbot. If a web server
   handles port 80, configure it to serve the challenge path for each tunnel
   DNS name, put the absolute webroot in `/etc/wildcontrol/acme-webroot`, and
   give `wildcontrol-agent` write access to its challenge directory. If the
   webroot is outside the Agent state directory, allow that challenge directory
   in the Agent's systemd `ReadWritePaths` and reload the unit. The Agent uses
   its own ACME account. Set `/etc/wildcontrol/acme-email` to a contact address
   before first issuance to register that account with email.
   A WildPaqet TLS session can begin forwarding after its first authenticated
   lane connects. Additional configured pool connections are established in the
   background with bounded handshake concurrency. Monitoring reports both the
   configured pool total and the currently healthy lanes.
4. After the tunnel state is `active`, select **Publish service** to open **Services** and enter a
   public listener such as `0.0.0.0:8444`. Create the route. It can start with one
   verified tunnel; add more verified candidates from the panel to enable
   failover and measured optimization. The underlying service on the exit must
   already be listening at the chosen destination.
5. Use **Edit** on an active generated tunnel to change its engine, pool,
   carrier, connection port, target or TLS settings with the same node identities
   and forwarding protocol. The Controller restarts the pair, verifies the
   authenticated probe, and restores the previous native configurations if
   verification fails. Published route addresses and the tunnel ID are retained.
   Use **Edit** on a server to change its display name or address for new
   configurations. The panel displays transfer rates in decimal MB/s.

For multi-location and multi-port service setup, open **Services** and select **Create a service with
multiple exits and ports**. Select one entry, up to eight exit locations, the
engine, carrier, first native connection port and each public port/destination
mapping. A single submission creates independent managed candidates for every
selected exit and mapping. The Controller persists the batch, schedules its
native deployments, and publishes each public route when its candidates finish
verification. A failed location remains visible; verified locations can serve
the port. The existing service route and tunnel tables provide lifecycle and
candidate editing. Use **Publish available** if a location is still provisioning
or unreachable and at least one verified candidate is already available. The
route can be expanded later. Each native pair uses a separate connection port beginning
at the selected first port; allow the requested range at the listening peer(s).

Permit the chosen Controller HTTPS port only from intended administrators and Agents, the
chosen connection port on the native listening peer, and the published service
port for intended clients. WildBack listens on the entry; the other generated
carriers normally listen on the exit. The installer leaves the site's firewall
and provider ACL policy under the operator's control.

The easy wizard provisions one Controller without a database. Redundant
Controllers, VRRP and provider load balancers use the advanced inventory-driven
workflow below. Existing RC2 fleets require a planned migration before installing
a new executable set; an easy install of a new fleet needs no RC2 configuration.

### Remove a V4 installation

Run `scripts/uninstall-v4.sh --dry-run` as root on each Linux node to list the
removal operations. Run `scripts/uninstall-v4.sh --apply` to stop and disable
all five V4 unit types, delete the dedicated ACME certificate lineage and renewal
hook, remove configurations, engines, managed runtime state and V4 service
accounts, and verify cleanup. Use `--operator-data` on the management host
after removing the other nodes to also delete its default private plan and
release download cache. Use `--plan /path/to/plan` for a custom plan directory.
This permanently removes local V4 configuration and tunnel state.

The V4 installer does not record the package or SSH state preceding installation.
Shared apt packages, SSH keys and authorization, the system journal and unrelated
firewall rules remain available. Restoring the entire OS to its exact previous
state requires a pre-installation snapshot or individually verified package and
SSH history. For an HA fleet, arrange removal of the dedicated PostgreSQL state
with the database administrator after stopping every Controller.

### Download and complete a public bundle manually

Build or obtain the archive for the target architecture. `package-v4-linux.sh`
builds for the current Linux architecture. A mixed architecture fleet can
provide one archive per architecture using `--extra-archive`.

The release archive contains WildPaqet, WildControl, WildBack, WildGuard and
WildSpeed, including the corresponding modified upstream sources, pinned
lockfiles and licenses. Verify the archive and all executable hashes before
using the local installer:

```sh
sha256sum --check wildpaqet-v4-linux-amd64.tar.gz.sha256
tar -xzf wildpaqet-v4-linux-amd64.tar.gz
bash wildpaqet-v4/scripts/complete-v4-bundle.sh ./wildpaqet-v4-local-linux-amd64.tar.gz
```

Use the resulting `wildpaqet-v4-local-linux-amd64.tar.gz` and its adjacent
checksum as the archive in the installation commands below. The ARM64 version
follows the same procedure using its architecture-specific release asset.

### First tunnel with two servers

Copy `deploy/examples/fleet-first-tunnel.json` from the extracted release.
Replace the example Iran and Kharej addresses and SSH targets with real values.
This profile has one controller on the Iran host and one agent on each host;
it requires no PostgreSQL. It provisions WildPaqet and WildGuard as two
verified TCP paths to the same application on Kharej port 443, and exposes a
stable Iran TCP listener on port 8444 with measured route optimization.
Adjust `target` on both candidates to the actual service address and port.
Make controller TCP 8443 reachable only from the operator and enrolled agents,
Kharej TCP 27100 and 27110 reachable from Iran, and Iran TCP 8444 reachable
from intended service clients. Probe and native forward ports stay on loopback.

Set `direction` to `direct` or `reverse` in a tunnel inventory. Reverse uses
the Entry's native listening port and certificate. For a manually specified
reverse WildGuard pair, provide a distinct loopback `entry_transport` address
in addition to the forward and metrics ports. The panel allocates it automatically.

```sh
cp wildpaqet-v4/deploy/examples/fleet-first-tunnel.json inventory.json
chmod 600 inventory.json
bash wildpaqet-v4/scripts/setup-v4.sh install inventory.json ./wildpaqet-v4-local-linux-amd64.tar.gz --plan-dir ./private-fleet --dependencies
```

The installer prints the Controller URL and location of the private admin
credential. Import `private-fleet/ca/ca.crt` into the administrator's browser
trust store and open the Controller HTTPS address, then connect with the admin
token. The tunnel rows should be active, and the `first-service` route should
have a verified active candidate before connecting clients to Iran port 8444.

### Build a local deployment archive from source

```sh
bash scripts/package-v4-linux.sh ./wildpaqet-v4-linux-amd64.tar.gz
cp deploy/examples/fleet.json inventory.json
chmod 600 inventory.json
```

Edit the inventory before deployment. Each host has a unique `id`, an `ssh`
target or SSH-config alias, its reachable management `address`, and a list of
roles (`controller`, `agent`, `probe`, or `lb`). An optional `tunnel_host`
overrides the management address used by tunnel peers. The `tunnels` objects
are the same fields accepted by the Controller's tunnel API. Probe URLs and
per-exit secrets are populated by the plan. Native loopback forwarding, common
entry listener addresses, duplicate bind ports, candidate ownership, and
consistent VRRP membership, addresses, IDs and peer sets are validated before
SSH deployment. A node's entry group route ID must match its VRRP route ID.

For an optional `lb` host, set `panel_host` to the DNS name clients will use
and `panel_port` (default 443). The installer generates its certificate and
an HAProxy configuration targeting all Controllers with verified certificates.
The controller names in that generated backend configuration are authenticated
through their generated certificate SANs. Configure DNS/routing for the panel
address on the intended network. For an existing provider-managed load balancer,
omit the `lb` role and configure its HTTPS readiness checks for `/healthz`.

Example optional member for the `hosts` array:

```json
{"id":"panel","ssh":"root@panel","address":"10.20.0.15","roles":["lb"],"panel_host":"panel.example.com","panel_port":443}
```

Make sure the database DSN has `sslmode=verify-full` and
`target_session_attrs=read-write`, and its `ca_file` names the local trusted CA
file. The plan copies that CA certificate to the Controller profiles and sets
the correct installed path. An existing standalone deployment configuration
can use one Controller and omit `database`. HA requires the shared database.

```sh
bash scripts/setup-v4.sh plan inventory.json ./private-fleet
bash scripts/setup-v4.sh deploy ./private-fleet ./wildpaqet-v4-linux-amd64.tar.gz --dependencies
```

The same operation can be issued as one command. It creates a new private plan
if needed and otherwise reuses the exact inventory-matching plan:

```sh
bash scripts/setup-v4.sh install inventory.json ./wildpaqet-v4-linux-amd64.tar.gz --plan-dir ./private-fleet --dependencies
```

If the PostgreSQL login/database already exist but the WildControl schema or
grants have not yet been initialized, add
`--schema-admin-dsn-file /secure/path/dba-dsn.txt`. The file must contain the
DBA connection URI and have private permissions. PostgreSQL client tools must
be installed on the workstation. The application login is granted only schema
usage and table select, insert and update. Provision and fence the DB cluster
using your infrastructure before executing this command.

The script checks all SSH identities, remote privilege and architecture before
installing on any host. With `--dependencies`, it bootstraps Python, tar, gzip
and core utilities before uploading to minimal targets that lack them. It installs
the runtime packages (OpenSSL, CA certificates, libpcap, account/service tools,
iproute2 and iptables) noninteractively, plus Keepalived or HAProxy on corresponding
hosts. It checks the required commands before service installation. Systemd must
already be the host service manager and SSH access must be configured.
It transfers host-specific profiles and the archive
into a private remote temporary directory. The archive's SHA-256 is verified
both on the workstation and remotely. Controller roles are installed first,
then the other hosts. `--dependencies` installs the required Debian/Ubuntu
runtime packages. The installer uses dedicated service accounts, checks configs
under their own identities, adds fleet CA trust only to the Agent service and
its native child processes, enables services, tests controller readiness and
authenticated probe echoes, and validates Keepalived/HAProxy configurations.
It checks live Agent heartbeats through the Controller and waits for each
tunnel's paired verification, the configured routes, all entry group members
and exactly one VIP owner for groups that use VRRP.

The `private-fleet` directory contains the fleet CA private key, the admin token,
the initial static node credentials, the per-host TLS keys and tunnel probe
credentials. Preserve it securely and do not publish it. Only a host's own
profile is transferred to that host. Initial static node credentials are shared
between the Controllers for repeatable unattended deployment. Dynamic node
enrollment and revocation can still be performed through the panel for later
hosts. Rotate static credentials with the coordinated HA procedure.

The script can be run again with the same inventory plan and archive after a
recoverable error. Different existing role configurations are rejected before
installation. For unchanged configurations the script can reconcile previously
queued jobs. A failed tunnel deployment is reported and must be investigated or
revised using a new tunnel ID. Do not regenerate the fleet CA or credentials to
retry an existing deployment. Upgrade/migration from an older live fleet needs
a planned maintenance window and its existing credentials and state. The fleet
installer rejects a different executable set while any local WildControl role
is running.

## Local installation and provisioning

When SSH orchestration is unavailable, transfer the archive and each host's own
profile over a trusted channel, verify the archive checksum, extract it, and run:

```sh
sudo bash wildpaqet-v4/scripts/setup-v4.sh apply /private/profile-directory --dependencies
```

When all hosts are installed, the operator can provision and verify the routes
using the same plan:

```sh
bash scripts/setup-v4.sh provision ./private-fleet
bash scripts/setup-v4.sh verify ./private-fleet
```

The script does not change firewalls, kernel TCP settings, or existing service
configurations. Restrict management, tunnel and VRRP ports using the site's
network policy. Starting VRRP before tunnels are verified is safe because its
mandatory local health check does not permit entry ownership until the routes
are ready. Initial commissioning must still include external client TCP/UDP
payloads, controlled Controller and entry outage scenarios and WAN quality tests.
The automated checks use the common tunnel probe workload and observed entry
health. They cannot certify an unrelated application at the destination.
