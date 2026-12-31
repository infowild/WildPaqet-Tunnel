# WildPaqet V4 control plane

For a fresh fleet, the [easy installer](V4-AUTOMATION.md#easy-installation-and-panel-first-configuration)
registers managed node profiles, certificate paths and private probe credentials
with the Controller. The panel's **Create tunnel using installed servers** form
selects the engine, carrier, peers, service target and connection port; the
Controller allocates loopback forward and metrics ports and prepares the matched
native configuration. Probe credentials remain private. Once verified, **Publish
service** configures a stable listener with one candidate or more; additional
verified candidates enable failover and optimization. The advanced native form
remains available for separately enrolled nodes and custom port or certificate
configurations.

For redundant Controllers, entry groups, production packaging and migration,
see [high availability and deployment](V4-HA.md). The standalone configuration
below remains available for smaller deployments and isolated testing.

Build the shared controller/agent executable from `core/` with:

```sh
go build -o wildcontrol ./cmd/wildcontrol
```

Engine identities in the management API are `wildpaqet` (existing Go core),
`wildguard` (HopGuard), `wildspeed` (Rakhsh), and `wildback` (managed Backhaul).
See [WildBack](V4-WILDBACK.md) for reverse pairing and managed carriers. Each engine retains its native
configuration and protocol. Set `binary` to the installed executable path.
For a local Linux amd64 or arm64 installation stage, run from the repository root:

```sh
bash scripts/stage-v4-linux.sh /path/to/new-output-directory
```

This builds all four engines and WildControl. WildGuard and WildSpeed are built
from pinned upstream commits using audited Rust dependency lockfiles and the
Musl target. Install the Rust 1.100.1 toolchain, the native Musl target and
`musl-tools` on the build host. The rebuilt versions retain upstream
attribution with a `+wild.1` suffix. Use a separate engine directory (such as
`/usr/local/libexec/wildpaqet`) to avoid colliding with the existing shell manager
command named `wildpaqet`. The stage retains upstream source references and a
`SHA256SUMS` manifest. Use `scripts/package-v4-linux.sh` for a local deployment
archive containing the installer, examples and service units.

## Controller

Create a private JSON configuration, for example:

```json
{
  "listen": "127.0.0.1:8443",
  "certificate": "/etc/wildcontrol/panel.crt",
  "key": "/etc/wildcontrol/panel.key",
  "state_file": "/var/lib/wildcontrol-controller/jobs.json",
  "admin_token": "REPLACE_WITH_UNIQUE_RANDOM_ADMIN_TOKEN",
  "nodes": {"entry": "REPLACE_WITH_UNIQUE_RANDOM_ENTRY_TOKEN"}
}
```

Replace placeholders with independently generated random credentials, at least
32 characters each. The state directory must exist and be writable by the
controller account. The listen address can be changed to the management network
address when remote agents are enrolled. Use a certificate trusted by the agents.
The `nodes` map may be empty initially. **Enroll a server** in the panel's **Servers** page
generates an agent credential shown once and stores only its SHA-256 digest.
Panel-enrolled credentials can be revoked from the node table; revocation
stops management access without forcibly stopping remote data-plane processes.
Revoked identities are reserved and outstanding operations are invalidated;
use a new node ID when enrolling a replacement and inspect any unmanaged
instances on the revoked server before decommissioning them.

```sh
wildcontrol controller -config /etc/wildcontrol/controller.json
```

Open the controller HTTPS URL in a browser and enter the admin token. The panel
provides node resources, engine telemetry, paired tunnel creation, native
configuration inspections, lifecycle actions, path tests, TCP/UDP failover
routes and pool trials. The token is kept in page memory.

The panel uses separate navigation pages: **Overview** for fleet and engine
health, **Servers** for enrollment and resources, **Tunnels** for native
deployments, **Services** for publication and multi-port/location configuration,
**Failover & HA** for candidate health and redundant entries, **Monitoring** for
traffic, instance tests and path recommendations, **Operations** for job results
and **Settings** for refresh frequency and appearance. On smaller screens the
menu opens from the top bar and records are displayed as labeled cards.

## Agent

Configure the managed root and the absolute executable allowlist to create new
instances from the controller. Optional static `instances` can still refer to
existing systemd units; the agent needs permission to start/stop those units.

```json
{
  "id": "entry",
  "token": "REPLACE_WITH_UNIQUE_RANDOM_ENTRY_TOKEN",
  "controller": "https://controller.example.com:8443",
  "managed_root": "/var/lib/wildcontrol-agent/instances",
  "engine_binaries": {
    "wildpaqet": "/usr/local/libexec/wildpaqet/wildpaqet",
    "wildguard": "/usr/local/libexec/wildpaqet/wildguard",
    "wildspeed": "/usr/local/libexec/wildpaqet/wildspeed",
    "wildback": "/usr/local/libexec/wildpaqet/wildback"
  },
  "instances": [
    {"id":"wp","engine":"wildpaqet","binary":"/usr/local/bin/paqet","config":"/etc/paqet/main.yaml","unit":"paqet-main.service"},
    {"id":"wg","engine":"wildguard","binary":"/usr/local/bin/hopguard","config":"/etc/hopguard/config.toml","unit":"hopguard.service","status_endpoint":"127.0.0.1:9090"},
    {"id":"ws","engine":"wildspeed","binary":"/usr/local/bin/rakhsh","config":"/etc/rakhsh.toml","unit":"rakhsh.service","status_endpoint":"/run/rakhsh.sock"}
  ]
}
```

```sh
wildcontrol agent -config /etc/wildcontrol/agent.json
```

The agent reports Linux host CPU, memory and load, installed engines, configured
pool size, service state and available native telemetry every ten seconds
(`sync_interval_seconds` accepts 2–30 seconds). WildGuard's local HTTP status,
WildSpeed's JSON socket and WildPaqet's and WildBack's private status files are mapped to pool,
active-stream and TX/RX counters. Static WildPaqet units can opt in by adding
`--status-file /path/to/private/status.json` to `run` and configuring the same
agent status endpoint. Counters measure logical stream traffic, including
protocol headers, rather than outer IP packets. Stale data is rejected.
The panel retains up to 360 telemetry samples per observed instance and graphs
TX/RX rates in Mbps. Counter resets and gaps are displayed as unknown rates.
Standalone mode keeps this rolling history in memory. Shared PostgreSQL mode
persists it across controller replica restarts and failover.

Managed instances have a private native configuration, status endpoint, bounded
engine log and persisted desired state. The agent supervises its local children,
restarts enabled instances following failure, checks ports before start and
restores state on restart. Linux parent-death handling prevents managed children
from surviving an agent crash. Controller outages leave the agent and its
routes running. The controller stores tunnel transitions and jobs atomically.
In HA mode, replicas share credentials, node state, metrics, jobs and entry
groups using PostgreSQL. Agent-side health is independent of the management
channel. For an entry group, the same listener can be activated on multiple
agents and a network-level VIP or external load balancer routes incoming flows
to a ready entry.

### Telegram monitoring

Create a bot with BotFather and enter its token in **Settings → Telegram
monitoring**. Open the bot from the panel and send the displayed `/link`
command in the bot's private chat within ten minutes. Pairing opens the
dashboard and enables alerts for that chat. The Controller makes outbound
HTTPS requests to `api.telegram.org` using long polling. Keep the bot dedicated to this
Controller and its replicas so another poller or webhook does not take over.

Use `/start`, `/menu` or `/status` to reopen the dashboard. Its buttons show the network
overview, servers and their last heartbeats, tunnels and individual service
ports, and open or recently recovered incidents. Refresh updates the current
message. The `/servers`, `/tunnels` and `/incidents` commands open their views
directly. Each alert links to the observed cause, start time, duration and
recovery status. Use **Mark as reviewed** in the alert details to remove that notice.
The bot preserves the other notices in a grouped message and keeps the incident
in **Incidents**. Telegram allows bots to delete messages for up to 48 hours.
For older messages, the bot replaces the notice with a link to **Incidents**.
A new occurrence after recovery gets its own alert even when its cause is
unchanged. A missing heartbeat means the Agent cannot be reached
through the control plane. The underlying server or network fault may require
investigation. The bot also reports activation of a standby tunnel and when an
issue clears. Only the paired private chat receives monitoring data.

Reconnect the bot on a replacement Controller after restoring a backup.
The bot token, chat pairing and delivered notifications stay with the original
state store. If the original Controller or its outbound connection is down, it
cannot deliver alerts until communication resumes.

To schedule a backup, enable **Send an encrypted backup and its passphrase
every 24 hours** after pairing the private chat. The first backup is due
24 hours after enabling the schedule. Each delivery generates a fresh
passphrase and includes it in the Telegram document caption so that the file
and its passphrase arrive together. Anyone with access to that chat can read
both. Use a trusted private chat. A busy or temporarily unreachable Controller
retries a failed backup. Pairing a replacement chat requires enabling the
schedule again.

### Automatic standby switches

Automatic failover is off by default for newly prepared standby tunnels and
standby servers. Use **Automatic failover** next to the standby tunnel in
**Tunnels**, or next to the standby plan in **Servers** or **Failover & HA**.
The per-server tables in **Services** and **Failover & HA** show **Standby
serving** when a listener selects a standby tunnel or a ready standby entry
reports ownership of the shared VIP. With an external load balancer, the tables
show backend readiness while the balancer reports which backend serves traffic.
Previously published standby paths keep their existing automatic eligibility
until you change the setting. The Entry Agent must support the new controls
and acknowledge the route update before it takes effect.

For a generated tunnel using a custom TLS certificate, enter the listening
server's IPv4 address or DNS name. Multi-port services and standby tunnel
batches request an address for each listening server. Enter the Entry address
for reverse connections and the Exit addresses for direct connections. Fleet
certificates use the previously configured server identity. On WildPaqet, a
custom TLS server name can verify a DNS certificate while dialing a separate
address. WildBack verifies the configured listening address itself.

Disabled standby tunnels still run verification probes. The route skips them
when selecting a path for new connections and datagrams. Existing TCP streams
stay pinned until they close. A disabled standby server can be verified on its
own addresses while its local readiness endpoints return HTTP 503 to VRRP
and load balancers. Configure external cutover to use those readiness checks.

### Controller backup and restore

Use **Settings → Backup & Restore** to download a passphrase-encrypted
`.wpaqbackup` file. Finish pending deployments, edits and removals first. The
file contains the Controller's durable enrollment, node profile, tunnel,
service, failover, job and traffic state. One-time enrollment codes and live
telemetry are excluded. Keep the backup and its passphrase in separate
locations.

Restore into an isolated Controller with an empty state file or a new shared
PostgreSQL state store. Configure the same static node credentials and profiles
from the original deployment configuration. The destination may have a
different admin token and TLS setup. Preview the file and verify its time and
inventory before confirming. Use a snapshot that reflects the fleet's latest
credential revocations, fence the original Controller and its replicas, and
reconnect Agents once the replacement is ready.

Keep independent copies of the private deployment plan, enrollment service
and SSH management files, controller TLS material, and each Agent's configured
`managed_root` with its engine and listener state. The panel restore recovers
Controller state and reuses the existing Agent files when the Agents report
again. It does not install engines, recreate missing Agent files or restore a
PostgreSQL server.

### Move a standalone Controller to a different domain or port

Use the migration script in an extracted Linux bundle on the original
Controller and on the replacement. The migration archive is encrypted with
GnuPG and contains the Controller's file-backed state, admin and node
credentials, Telegram settings, private fleet plan, fleet CA and the SSH
identities generated by panel enrollment. Keep the original and its Agents
intact until cutover. Pause panel changes after the backup. The cutover
checks for stale topology before switching existing Agents.

On the original Controller, install `gpg` if needed and run as root:

```sh
export GPG_TTY="$(tty)"
python3 scripts/migrate-controller-v4.py backup \
  --plan /root/wildpaqet-fleet --output /root/controller-migration.gpg
```

Copy the encrypted file to the new server. On that server, install the
Controller runtime dependencies, including Certbot, OpenSSL and GnuPG.
Point the new DNS record to the server and allow incoming TCP 80 for
certificate validation and the selected HTTPS port for panel and Agent
connections. If an existing web server handles port 80, serve
`/.well-known/acme-challenge/` and pass `--webroot` to the restore command.

```sh
python3 scripts/migrate-controller-v4.py restore /root/controller-migration.gpg \
  --plan /root/wildpaqet-fleet --domain panel-new.example.com --port 9443 \
  --id controller-new --ssh root@panel-new.example.com --email admin@example.com
```

The replacement stays stopped after restore. From it, verify SSH host keys
and authorize access to the old Controller and any statically installed
Agents using your existing admin access. Panel-enrolled Agent identities
and their pinned host keys are restored automatically. Direct Agents need
access to the new HTTPS endpoint. The script recreates the verified,
loopback-only reverse SSH links recorded in the plan. The replacement
Controller must be able to establish SSH connections to those nodes.

```sh
python3 scripts/migrate-controller-v4.py cutover --bundle /path/to/wildpaqet-v4-linux-amd64.tar.gz
```

Pass `--bundle` once for each architecture needed for panel enrollment.
Cutover fences the old Controller and checks that each Agent can verify the
new HTTPS endpoint before changing any Agent configuration. It keeps node
IDs, tokens and managed tunnel files, and checks Agent reports and previously
ready routes on the replacement. An Agent restart can briefly interrupt its
tunnels. If preflight fails before switching any Agent, the script can bring
the previous Controller back. If an Agent fails during cutover, resolve its
connectivity and rerun the same command. Use `--source-fenced` only when
the original Controller is already isolated and cannot manage the fleet.

Shared PostgreSQL and redundant Controller deployments use their own
database and replica migration procedure.

## Install the services

After staging binaries and preparing the JSON configuration, run the install
script on each intended host with its role:

```sh
sudo bash scripts/install-v4-service.sh --prepare controller
# Install the certificate and key with service-account read permissions.
sudo bash scripts/install-v4-service.sh controller /path/to/staged-engines
sudo bash scripts/install-v4-service.sh agent /path/to/staged-engines
sudo bash scripts/install-v4-service.sh probe /path/to/staged-engines
```

Install the controller and agent roles on their respective hosts and the probe
role on exit hosts. The installer
creates separate service users, installs fixed engine paths and systemd units,
verifies the staged checksum manifest and restricts the role's config permissions.
The parent config directories must allow the service user to traverse them; keep
the configuration and private key files themselves restricted. Ensure the configured certificate
and key files are readable by the corresponding role, and the managed root and
controller state file reside under their respective systemd state directories.
Then enable the required service. Agent capabilities include raw sockets and
privileged sockets for managed carriers; legacy externally managed systemd
units require separately configured service permissions. No remote firewall or
kernel settings are modified by the installer.

## Create and revise a tunnel

In **Tunnel deployments**, choose an enrolled entry and exit that advertise
the desired engine, select a carrier, choose the pool size and set the listening
tunnel port, entry service forward and its destination. Select Direct for an
entry-initiated connection or Reverse for an exit-initiated connection. In both
cases application traffic enters at Entry and reaches the target on Exit. Configure an additional
loopback forward for the authenticated exit probe (see below). For WildGuard,
choose individual loopback metrics ports on both nodes. Reverse WildGuard also
requires a separate private carrier port (allocated automatically in the panel).
WildPaqet TLS modes and WildBack WSS require the certificate and key on the
listening node and the CA on the dialing node. Native configurations
can be supplied as a matched pair for advanced carriers and NIC-specific settings.

The controller generates independent credentials, stages the exit, checks local
ports and starts the engine, stages the entry, then verifies real application
traffic. Only a verified tunnel becomes active. An unsuccessful deployment
removes its newly created entry and exit instances. The controller resumes an
interrupted transition from durable jobs. Pair lifecycle actions stop the entry
before the exit, start the exit first and reverify, or remove both managed ends.

For an editing operation, create a new revision using the existing settings and
fresh tunnel, service-forward, probe-forward and metrics ports. The original
instance remains available. Inspect native configuration and recent engine logs
through the panel; sensitive values are redacted, and only the local allowlisted
instance configuration and bounded log tail are accessible.

Generated carriers: WildPaqet stealth/H2/direct TLS, WildGuard tcp-mux/tcp-tls/
ws-mux/wss, WildSpeed tcp/tls/ws/wss/QUIC/QUICv2/KCP, and WildBack
tcp/tcpmux/ws/wsmux/wss/wssmux. Matched native config
editing covers engine-specific options (raw KCP, raw carriers, multiple native
links, FEC, advanced routing). Native engine validation still applies. The
managed integration tests exercise these generated carriers in both directions.

The Carrier menus show the stream and authentication differences between engines.
Use the native identifiers above when writing API requests or existing configurations.

| Similar labels | Differences |
| --- | --- |
| TCP, WS and WSS in WildGuard and WildBack | WildGuard uses Yamux, carries TCP and UDP forwards, and uses shared-key authentication. Its TLS variants bind that authentication to the TLS connection. WildBack uses SMUX for the `mux` variants and individual connections for the others. Its WSS variants verify the peer certificate, and its `tcp` carrier supports combined TCP/UDP forwarding. |
| TCP, TLS, WS and WSS in WildSpeed | The generated configuration uses a Noise-authenticated, encrypted session over each carrier. The session protocol differs from both WildGuard and WildBack. |
| KCP in WildPaqet and WildSpeed | WildPaqet's raw KCP requires matched native configurations. WildSpeed's generated KCP uses a UDP transport and the WildSpeed authenticated session. |
| QUIC and QUIC v2 in WildSpeed | The `quic` mode uses Quinn and includes the upstream `quic-quinn` alias as a single choice. The `quicv2` mode uses Rama's QUIC v2 implementation. |

Raw WildPaqet KCP uses matched NIC-specific native configurations. For Reverse,
set `reverse: true` on both peers, set the Entry's transport role to `server`
and the Exit's role to `client`, and retain forward listeners on Entry. The raw
KCP regression uses an isolated veth pair for TCP, UDP and reconnection.

The panel defaults to a two-second refresh interval; the existing setting can
be changed under Settings. The Controller's compiled version is displayed in
the sidebar and Settings, and the Agent reports the installed WildPaqet core
version on the Servers page. New fleet installations use two-second heartbeats.
HopGuard v1 reports the Direct pool on Entry, while its Direct Exit does not
report pool counts. The panel marks the latter as unavailable and retains the
native stream and byte counters.

## Management API

Send the admin token as `Authorization: Bearer <token>`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/v1/nodes` | Node and engine inventory, status, telemetry |
| GET | `/v1/metrics?node=entry&instance=wp` | Rolling metrics history and directional traffic rates |
| POST | `/v1/traffic/reset` | Reset shared traffic totals while keeping the latest native counters as baselines |
| POST | `/v1/nodes/enroll` | Generate a new node credential, returned once |
| POST | `/v1/nodes/{id}/revoke` | Revoke a panel-enrolled identity and invalidate pending operations |
| POST | `/v1/nodes/{id}/remove` | Delete a server from inventory after its managed resources have been removed |
| POST | `/v1/jobs` | JSON `{ "node":"entry", "instance":"wp", "action":"start" }` (or `stop` / `probe` / `inspect`) |
| GET | `/v1/jobs` | Pending and completed jobs |
| POST | `/v1/jobs/{id}/remove` | Delete a completed operation record that is no longer referenced |
| GET | `/v1/recommendations?source=entry&destination=exit&policy=balanced` | Latest comparable measurements, ranked by the selected policy |
| POST | `/v1/optimize` | Compare paired trials, policy and scoring targets |
| POST/GET | `/v1/tunnels` | Queue matched deployment or list tunnel lifecycle state |
| POST | `/v1/tunnels/{id}/action` | Pair action `start`, `stop` or `remove` |
| POST | `/v1/routes` | Create or revise a stable entry route with verified candidates |
| POST | `/v1/routes/{id}/remove` | Remove a route on the specified node |
| POST | `/v1/services/{id}/remove` | Delete a complete multi-location service (`{}`) or one public port (`{"port":8444}`) and its owned pairs |
| GET | `/v1/removals` | List pending and failed resource deletions |
| POST | `/v1/removals/{id}/retry` | Retry a failed deletion without releasing its reservations early |

Deleting a tunnel updates dependent entry routes to remove its candidate and
deletes a listener if the last candidate is removed. A service-owned port is
deleted along with its dedicated tunnel pairs. Other ports and remaining
candidates keep their configuration. A redundant entry group must maintain at
least two verified candidates per member, so delete the group or add a candidate
before removing a tunnel that would violate that requirement. Resource IDs and
ports are released after the entry and exit Agents acknowledge cleanup. Failed
cleanup work remains available for retry under **Operations**. From **Servers**,
deleting an empty Agent node starts verified remote removal of its V4 services,
dedicated management key and private Fleet records. An unfinished enrollment
can be removed from the same page. The server ID is reserved until cleanup is
confirmed, then becomes available for a fresh enrollment. Emergency revocation
disables the credential immediately and leaves cleanup for the operator.

The optimization API also supports inspecting operator-supplied paired trials.
The agent performs automatic periodic route measurements and changes the
selected candidate when the live route policy permits it.

## Multi-server failover and automatic optimization

Create at least one verified tunnel on an entry node. For failover, use two or more independent
loopback service forwards that reach the same logical service. They may point
to different exits or use different carriers, engines and pool profiles. Create
a stable route listener from the panel and select TCP, UDP or both. A route can
contain up to eight candidates. The entry agent owns the stable listener, so the
controller is outside the packet path. The agent uses authenticated one-frame
health checks and sequential full quality probes to avoid competing bulk tests.
The default panel interval is 60 seconds; health checks run every five seconds.
Two consecutive health failures trigger selection of a recently verified healthy
backup. If no verified backup is available, the route stops accepting new flows.
TCP flows on a healthy old candidate continue without replay. UDP mappings
remain pinned while healthy and are recreated on the backup after a confirmed
failure; application-level session continuity across an unavailable server is
dependent on the application protocol. UDP service payloads are independently
tested in the local lab; routine route health is the authenticated TCP probe.

Enable automatic optimization to compare candidates with the selected policy.
Three independent paired quality wins, at least three score points improvement,
no extra loss, and explicit latency, jitter and bidirectional goodput tolerances
are required. New flows switch to the candidate, then a fresh measurement checks
it again. A failing or regressing verification restores the previous candidate;
the previous instance is retained and a two-minute switch cooldown limits
oscillation. Health failover bypasses that quality cooldown when a path fails.
The UI reports active/previous path, reason, quality metrics and health. Route
updates keep the existing listener when its address and protocol are unchanged.

For a measured **Pool trial**, select the active generated tunnel of an
optimization-enabled route, enter unused ports and the exit probe credential.
The controller proposes a one-connection increase or reduction according to
recent loss, latency, jitter, directional goodput and available host CPU
measurements. It only creates a new isolated candidate when these measurements
justify exploration, verifies it and attaches it to the route. The existing
candidate remains available; automatic route optimization compares and rolls
back as described above. The trial requires operator-provided spare ports and
credential. Kernel sysctl changes are outside this optimization policy.

## Common application probe

Run an authenticated HTTPS probe endpoint on the exit node, preferably on
loopback. Configure the candidate tunnel's TCP forward to that endpoint.

```json
{"listen":"127.0.0.1:25100","certificate":"/etc/wildcontrol/probe.crt","key":"/etc/wildcontrol/probe.key","token":"REPLACE_WITH_UNIQUE_RANDOM_PROBE_TOKEN"}
```

```sh
wildcontrol probe-serve -config /etc/wildcontrol/probe-server.json
```

On entry, create a probe definition using the forwarded address and a hostname
or IP matching the probe certificate. The entry must trust that certificate.

```json
{"url":"https://127.0.0.1:25102","token":"REPLACE_WITH_UNIQUE_RANDOM_PROBE_TOKEN","candidate_id":"wp","source":"entry","destination":"exit"}
```

Run `wildcontrol probe -config /etc/wildcontrol/probe-client.json` for an
individual result, or add the same object as the `probe` property of the local
instance in agent configuration. The panel's Test action queues the job and
stores its measurement in controller state. Its source and candidate ID must
match the node and instance IDs. Configure candidates on multiple nodes to
measure each directed pair. Select a measured path and policy in the panel to
compare candidates. Initial ranking targets are a 30-minute freshness window,
24 samples, 5% application loss limit, 100 ms RTT, 20 ms jitter and 100 Mbps
bidirectional goodput; these are calibration targets, not performance claims.

The fixed workload checks 24 authenticated 1 KiB echo transfers, measures p95
application RTT and jitter, then transfers and integrity-checks 1 MiB in each
direction. The whole operation is bounded to 45 seconds. Each probe server has
a four-request concurrency limit. It measures application-level performance
rather than IP loss and does not saturate a production link for long periods.
Durations below one millisecond use a conservative one-millisecond floor to
avoid falsely precise or infinite loopback estimates.

## Pool draft

All engines expose native parallel connection settings:

| Engine | Native setting |
|---|---|
| WildPaqet | `transport.conn` |
| WildGuard | `[pool] size` |
| WildSpeed | `lanes` |
| WildBack | `connection_pool` (exit client), `wild_pool` (entry server) |

Generate an isolated draft for a pool trial while preserving the other parsed
settings. Config formatting and comments may be rewritten. The output must be
a new file, and the tool never overwrites the running configuration.

```sh
wildcontrol pool-draft -engine wildguard -config config.toml -size 4 -output trial.toml
```

Validate the draft with the matching engine and run a controlled paired trial
before deployment. A bigger pool may increase contention or latency; the
optimizer therefore evaluates delivery, latency, jitter and both directions of
goodput rather than automatically increasing the pool size.

## Verification

```sh
go test -count=1 ./internal/control ./cmd/wildcontrol
go vet ./internal/control ./cmd/wildcontrol
```

Local development tests cover HTTPS communication, credential isolation,
inventory, job delivery and failure reporting, persistence, configuration mapping
and optimization quality checks. In an isolated Ubuntu WSL network namespace,
the real WildPaqet build, HopGuard v1 release and Rakhsh v0.2.0 release each
passed all 24 application echoes and both integrity-checked transfers through
their tunnel. WildGuard and WildSpeed also reported at least two active pool
members. The actual controller and two agents subsequently discovered all three
engines, queued three native tunnel probes, and ranked the three resulting
measurements through the management API. Upstream release binaries were checked against the GitHub release
asset SHA-256 digests before use. This was a loopback connectivity test; wide-area
server-to-server validation and field calibration are pending.
The expanded three-agent isolated lab generated and activated all three native
engine pairs through the controller and transferred real TCP and UDP payloads.
Each engine reported an active pool, including WildPaqet's newly instrumented
status. Invalid entry configuration triggered paired rollback. A stable TCP/UDP
route remained reachable after deliberately stopping its active exit engine and
selected the other logical exit. A route revision kept the same listener and
engine inspection returned redacted settings. With 120 ms controlled application
delay, the controller proposed a smaller pool, staged and verified the new
candidate and attached it to the existing route without interrupting the
baseline. Separate deterministic tests exercise quality-switch rollback and
UDP mapping preservation. In the lab, the logical nodes share one isolated
Linux host; physical multi-server WAN behavior still needs site validation.
The browser inventory, directed path selector and ranking display also passed a
Playwright session against an isolated simulated fleet, with no browser console
errors. The simulated numbers are UI fixtures, separate from native tunnel
measurements. The control package passed twenty repeated tests after adding a
conservative timing floor, plus Linux race tests and `go vet`.
The final isolated lab run also exercised paired stop, start, re-verification
and removal. A subsequent browser session against the controller fixture
verified tunnel creation, TCP/UDP route creation, traffic history, node
enrollment and revocation, with no console errors or warnings. Regression
tests cover history bounds, directional rates, counter resets and credential
revocation across controller restarts. A clean AMD64 staging run verified the
four binary checksums in `SHA256SUMS` and executed the staged engine version
commands. The controller was also cross-compiled for Linux ARM64.
All three systemd unit definitions passed `systemd-analyze verify` against
the locally compiled Linux controller/agent executable, using its temporary
build path for `ExecStart` during verification.
