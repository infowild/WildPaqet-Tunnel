# WildPaqet V4 high availability and deployment

## Topology

Run at least two WildControl controllers on different Linux hosts. They use a
single PostgreSQL database cluster with one fenced writable primary and
synchronous standby replication. Each entry host runs an independent Agent,
local tunnel instances and a stable TCP/UDP route. The entry hosts must use
independent candidate paths to equivalent application destinations.

```mermaid
flowchart LR
    Operator --> LB[Redundant HTTPS load balancer]
    LB --> CA[Controller A]
    LB --> CB[Controller B]
    CA --> DB[(HA PostgreSQL)]
    CB --> DB
    EA[Entry Agent A] --> CA
    EA --> CB
    EB[Entry Agent B] --> CA
    EB --> CB
    Client --> VIP[Shared IPv4 address / external L4 load balancer]
    VIP --> EA
    VIP --> EB
    EA --> XA[Exit A]
    EA --> XB[Exit B]
    EB --> XA
    EB --> XB
```

Controller replicas can both accept requests. The database row lock serializes
mutating requests across replicas, and the HTTP response is buffered until the
state transaction commits. Auth, tunnel transitions, agent inventory, jobs,
revocations, entry groups and rolling metrics are shared. Reads use the writable
primary. If the database is unavailable, management returns HTTP 503. Existing
agents retain their local routes and continue independent health checks.

The entry group configures the same IPv4 wildcard listener and protocol on
two to eight entry hosts. Local readiness requires a verified active path,
fresh authenticated health and all required TCP/UDP listeners. A standby keeps
its tunnels warm. Keepalived can move a virtual IPv4 address on one shared L2
network. A managed redundant L4 load balancer is the cross-datacenter option
when the provider supports TCP and UDP and entry-aware health checks. A virtual
IP does not migrate established TCP connections or UDP application state across
hosts. Clients reconnect following a host outage. Healthy flows remain pinned
when only an exit or the selected local engine changes.

## 1. Build and install the local deployment package

On the matching Linux architecture (amd64 or arm64), install the current Go
toolchain required by `core/go.mod`, a compiler, libpcap development headers,
`curl`, `tar` and CA certificates. On Debian/Ubuntu this includes `build-essential`
and `libpcap-dev`. Build as an unprivileged operator:

```sh
bash scripts/package-v4-linux.sh /path/to/wildpaqet-v4-linux.tar.gz
```

Transfer the archive and its SHA-256 file to your own servers over your trusted
administrative channel. Verify the outer digest against the trusted value, then
extract as an unprivileged user. The inner binary manifest is checked again by
the root installer. WildPaqet uses libpcap at runtime, so install the distribution
libpcap runtime package on Agent hosts. The independently sourced engine
binaries retain their upstream licensing and version strings. The package is for
the operator's own deployment. Review the upstream corresponding-source and
license obligations before publishing any archive containing external binaries.

```sh
sha256sum --check wildpaqet-v4-linux.tar.gz.sha256
tar -xzf wildpaqet-v4-linux.tar.gz
cd wildpaqet-v4
```

The package includes the installer, systemd units, database schema, configuration
examples and guides. Prepare the service account first, then set its config and
certificates. For example, for a Controller host:

```sh
sudo bash scripts/install-v4-service.sh --prepare controller
```

On each host,
install only the service roles it needs. The installer copies the verified
binaries under `/usr/local/libexec/wildpaqet`, creates separate service accounts,
validates the config as the service account and installs the unit.

## 2. Shared PostgreSQL

Use a managed PostgreSQL HA service or a database cluster administered with a
quorum-based coordinator such as Patroni. The controller does not run database
promotion itself. Use three database fault domains where feasible, synchronous
replication and fencing of the previous primary before promotion. The driver
requires `sslmode=verify-full` and `target_session_attrs=read-write`, using the
database CA and appropriate DNS names. It sets `synchronous_commit=remote_apply`
for its sessions. PostgreSQL must also be configured with synchronous standbys.
Without them, `remote_apply` cannot provide replicated durability. For Patroni,
configure the following dynamic options as part of its separately secured DCS
cluster and enable the production watchdog/fencing mechanism:

```yaml
synchronous_mode: "on"
synchronous_mode_strict: true
synchronous_node_count: 1
```

PostgreSQL writes may pause when there is no eligible synchronous standby.
The data plane continues forwarding while management waits for a safe database.
Never run independent database primaries using the same WildControl cluster ID.
See the [PostgreSQL HA guide](https://www.postgresql.org/docs/current/warm-standby.html)
and [Patroni replication modes](https://patroni.readthedocs.io/en/latest/replication_modes.html).

On the database primary, as the database administrator, create a dedicated
login and database. Supply a strong unique password interactively, then apply
the schema as the database owner.

```sql
CREATE ROLE wildcontrol LOGIN;
\password wildcontrol
CREATE DATABASE wildcontrol;
\connect wildcontrol
\i /trusted/path/deploy/postgres/schema.sql
GRANT USAGE ON SCHEMA wildcontrol TO wildcontrol;
GRANT SELECT, INSERT, UPDATE ON wildcontrol.state TO wildcontrol;
```

The application role needs neither schema creation nor superuser rights.
Restrict TCP 5432 to controller addresses and database replication peers, using
TLS and authentication. Back up `wildcontrol.state` with the same protections
as engine credentials. It contains pending native configurations and the history
of operations. Take regular encrypted backups and test restore procedures in a
disposable isolated database. The state is written as one transactionally locked
document per cluster, with bounded per-instance metrics. Calibrate write latency,
database I/O and storage growth for the actual fleet before scaling substantially.

During DB failover, point the DSN at the promoted writable primary, either using
the verified multi-host form or the provider's primary endpoint. A controller
rejects a database row whose credential fingerprint differs from its config.

## 3. Controller replicas and web panel

Use `deploy/examples/controller-ha.json` on each host, adjusting the management
listen IP, certificate and key paths as required. Use unique certificates valid
for the individual controller DNS names and the same `database.cluster`, admin
token and static node credential map on each replica. It is easiest to use an
empty static map and enroll Agents in the panel. Generate random distinct tokens
with `openssl rand -hex 32`. For PostgreSQL URL credentials, percent-encode any
reserved characters. Store the password and certificates in root-controlled
config files only. Keep the database CA and service-readable TLS key files under
`/etc/wildcontrol`, outside home directories restricted by systemd.

Use a root-owned `/etc/wildcontrol` directory with traverse permission for the
service accounts (for example `0755`) and private config and key files. Grant the
service user's group read access to its own private key and necessary CA files.
The installer sets the role configuration to `root:<role>`, mode `0640`. For a
new cluster, run the first controller, verify readiness, then run the second.

```sh
sudo bash scripts/install-v4-service.sh controller ./bin
sudo systemctl enable --now wildcontrol-controller
curl --fail --cacert /path/to/controller-ca.crt https://controller-a.example.com:8443/healthz
```

Repeat using the second host's certificate and network address. The readiness
endpoint returns HTTP 204 if the shared state is reachable with the correct
credentials and the database is writable. Put both controllers behind an
existing redundant HTTPS load balancer for a single panel URL, checking
`GET /healthz` and accepting only HTTP 204. Keep backend TLS verified. The
optional `deploy/haproxy/wildcontrol.cfg.example` shows HTTPS re-encryption with
separate verified DNS identities. Adapt it to the site's LB version, addresses
and certs, and run `haproxy -c -f ...` before activation. The LB itself requires
redundancy. Agents can use both replica addresses directly and remain independent
of the panel URL. No sticky browser sessions are required.

To import an existing standalone V4 controller, stop and fence all writers to
its state file, back it up, then temporarily set `database.bootstrap_state_file`
to the old private JSON path on the first shared controller. Remove `state_file`
from that configuration. Initial state is imported only when the database cluster
row is created. After verifying enrollment, jobs and tunnel records, remove the
bootstrap option. Existing Agents refresh inventory. Never keep the previous
standalone Controller running while shared replicas manage the same nodes.

For coordinated static credential rotation, stop all replicas, update their
private configs, run `wildcontrol credential-hash -config ...` to get the new
fingerprint, and have the DBA change only the matching cluster row's `credentials`
using `decode('<new hex fingerprint>', 'hex')`. Start both replicas only after
their configs agree. Keep the fingerprints and backups private. Dynamic node
enrollment and revocation do not require this operation.

## 4. Agents and redundant entry group

Enroll each distinct host in the panel. Copy `deploy/examples/agent-ha.json` into
`/etc/wildcontrol/agent.json`, replacing the ID, token, URLs and local settings.
The `controller_cluster` must match the shared cluster. The agent retains the
last successful Controller URL and tries another on transport failure, HTTP 5xx
or HTTP 429. It accepts jobs only from the named cluster and does not retry
authentication failures elsewhere. Replicas must point to the same database.
For an exit-only Agent, omit `health_listen` and `entry_vips`. Trust the
controller HTTPS certificates with the system trust store on each host.

```sh
sudo bash scripts/install-v4-service.sh agent ./bin
sudo systemctl enable --now wildcontrol-agent
```

Install authenticated Probe services on the planned exit hosts using the sample
`probe-server.json`. Use fresh tokens and trusted TLS certificates that match
the forwarded probe URL. Keep probe and native metrics listeners loopback-only
where possible. Enable only needed tunnel and service ports on firewalls.

From the panel, create at least two verified tunnel candidates on **each** entry
node, with unique tunnel IDs and loopback forwarding endpoints. Each candidate
must reach an equivalent service at an exit. In **Redundant entry groups**, give
the route an ID such as `public-service`, use the same `0.0.0.0:PORT` listener and
protocol on all entries, and select at least two candidates per member. The
Controller validates all members before queueing their jobs in one transaction.
Each Agent installs its route independently. Wait for every member to report
ready. A failed or offline member is visible in the group and its operation
history. Submitting the same group ID, listener, protocol and membership again
allows changing the candidate selection after pending operations finish.

The wildcard listener is needed so a standby can bind before receiving the VIP.
Restrict direct access to this port on physical addresses if the service is
intended to be accessible only from the virtual address. The Linux IPv4 UDP
relay preserves the destination IP on replies to the VIP. Each entry Agent's
`entry_vips` maps the group ID to the virtual address and reports ownership
visible from its interfaces. The panel shows readiness, ownership and conflicting
observations. A missing heartbeat cannot prove a partitioned host has released a
VIP. Use the network-level checks below to confirm ownership.

## 5. Shared IPv4 entry address (keepalived)

This option requires a dedicated private L2 network with stable real addresses,
unique VRRP router IDs per network and provider support for floating IP and ARP
updates. Use the same VIP, prefix, VRID, group ID and peer set on every member.
Set unique priorities and source addresses. The generated configuration requires
Keepalived 2.3.x features. It uses unicast VRRP v3, validates peer address and
TTL, runs its local health script as `wildcontrol-agent`, and starts every member
in BACKUP with `nopreempt`. A recovered primary stays standby while another
ready host owns the VIP. The mandatory check faults a node whose route is not
ready. Permit IP protocol 112 only from the expected entry peers on the chosen
interface. VRRP is a network protocol and does not provide cryptographic fencing;
isolate its network and ensure the same VIP cannot be assigned elsewhere. For
cross-site or networks where VRRP traffic can partition, use an externally fenced
floating IP or redundant L4 load balancer furnished by the infrastructure.

Install keepalived using the distribution's package manager. Adapt
`deploy/examples/vrrp-entry.json` for each host. Generate a config for `entry-a`,
using `.12` as its peer, and for `entry-b`, using `.11` as its peer and a distinct
priority. The `health_address` must equal that Agent's `health_listen`.

```sh
sudo /usr/local/libexec/wildpaqet/wildcontrol route-ready -health 127.0.0.1:26000 -route public-service
sudo /usr/local/libexec/wildpaqet/wildcontrol vrrp-config -config /etc/wildcontrol/vrrp-entry.json > keepalived-v4.conf
sudo keepalived -t -f keepalived-v4.conf
```

For a dedicated keepalived deployment, install the validated config as
`/etc/keepalived/keepalived.conf`, owner root, mode `0600`. On an existing VRRP
installation, merge the generated global/script/instance sections into its
configuration and verify distinct identifiers before enabling the service.

```sh
sudo systemctl enable --now keepalived
ip -4 address show dev eth0
```

The generated health script returns success only while the data-plane route has
completed the common probe, the active path is fresh, and the required listeners
are operational. It is independent of management connectivity. It tests tunnel
forwarding to the authenticated probe destination. If your application has its
own readiness requirements, include an application health check at the network
edge. Keep local health bound to loopback. For an external LB, expose just the
required readiness response through a protected health-check proxy on the private
management network. Use the provider's TCP/UDP health and traffic policies.

Before deleting a group, withdraw its VIP/load balancer membership safely and
confirm that users have been migrated. **Remove listeners** queues removal on
all member Agents. Offline members retain their last local config until they
receive the removal job. Revoked members require local inspection and cleanup.

### Prepare a standby for existing public ports

Open **Services → Set up automatic failover** or **Failover & HA → Automatic
entry failover**. Select the primary and standby, then check the published tunnels
and service ports to mirror. A selected multi-location port keeps all its
published exit locations. The selectors show node reachability and route readiness. Both entries must
report local route health. Update the Controller replicas and the selected
Agents before preparing a standby. Use managed generated tunnels and IPv4
wildcard listeners. A multi-location service must have all its configured exits
published on the primary. Advanced native configs, custom TLS, and reverse dial
address overrides need a separate migration plan.

The Controller assigns a failover ID and selects native ports using the original
tunnel settings, its reservations, and the listeners recently reported by the
Agents. The preview lists each public port, source tunnel, exit destination and
new native listener. Direct listeners are on the exit and reverse listeners are
on the standby entry. The Agents still verify local binds when deploying. Network
firewalls must permit the ports shown in the preview. **Prepare standby** queues independent
native pairs. The Controller publishes each standby port only after all of
that port's expected exits verify. The source routes, native pairs and public
listeners continue serving independently.

When both entries are ready, choose **Configure cutover**. Carry the same
public ports on a stable client-facing address.

- **Shared IPv4 address (VRRP)** generates a Keepalived configuration for each
  host on the same supported Layer 2 subnet. Validate both files with
  `keepalived -t -f <file>`. Install the primary first and confirm that it owns
  the VIP before starting the standby. Each host checks every selected port
  locally. A host with an unready route releases the VIP. A recovered primary
  stays in backup while the current owner is ready.
- **External TCP/UDP load balancer** supplies the two backend health paths,
  using `/ready-set?route=…&route=…` on the Agent. Each path returns HTTP 204 only
  when every listed route is ready. On each backend, proxy just that check
  through a private service limited to the balancer. Configure the provider to
  prefer the primary, use the standby on failure, and listen on the original TCP
  and UDP ports. Apply the same health decision to all selected ports. Clients
  that connect straight to the primary's individual IP need to move to the
  stable frontend.

Test cutover in a maintenance window by interrupting a primary tunnel path and
checking the public ports through the stable address. Test recovery and verify
the chosen failback policy. Existing connections may need to reconnect. Update
the frontend or VRRP configuration before removing any route in its health set.

### Retry failed operations

- **Servers → Retry connection** checks for a fresh Agent report. On the
  original management host, it starts the installed Agent over saved SSH or
  restarts that Agent's dedicated SSH management link. The Servers page reports
  stale heartbeat, SSH or forwarding errors. For a failed enrollment, use
  **Retry enrollment** and supply the current SSH credentials.
- **Services → Retry route check** runs fresh checks on the published route
  while keeping its listener and tunnel configuration. The **Route status**
  column reflects current readiness. **Retry failed port** retries deployment
  or publication failures for that port.
- **Tunnels → Retry tunnel check** probes the existing tunnel. **Retry tunnel**
  retries a failed generated deployment or a failed start with existing
  managed instances. Finish outstanding cleanup first if the operation
  reports an incomplete rollback.

An authenticated health check can restore a previously verified path while its
measurement is still fresh. The Agent checks a newly reachable path with an
expired measurement again before routing traffic to it.

In **Operations**, **Current issues** shows the latest fault reported for a port,
tunnel, engine, Agent, or deployment. **Public port history** records the
observed cause and the interval during which the entry reported the fault.
**Delete all logs** clears ended port incidents and deletable operation records.
Current faults and records required by deployment or cleanup stay available.

**Monitoring → Traffic per server** and the **Entry traffic** column in
**Tunnels** use totals saved by the Controller. The first Agent report with
counters includes the bytes the native instance still reports. Later reports
add changes to that total, including traffic from a detected counter restart.
The same totals appear in different browsers and survive Controller restarts.
Replicas backed by the same cluster database share the totals during upgrades.
The fleet summary can include traffic from both ends of a tunnel. **Reset
totals** applies to the Controller and every browser. Older browser-only
history remains available separately on the browser that recorded it, since it
can overlap with the Controller totals.

## 6. Site acceptance and rollback

On the actual site, with a test service and independent client, verify:

1. HTTPS management works via the redundant panel address and both direct
   Controller addresses. Each Agent reports correct inventory and cluster.
2. Start a harmless probe or inspection operation, stop one Controller and
   confirm completion and history through the other. Restart the failed replica.
3. Exercise the database cluster's fenced promotion procedure. Confirm the
   prior enrollment, pending/completed job state and new writes. A missing quorum
   must result in unavailable management while existing tunnels still operate.
4. Verify entry readiness on both hosts and exactly one VRRP owner (or provider
   LB membership). Send real TCP and UDP payloads through the client-facing
   service. Stop the active Agent or isolate the active entry in a maintenance
   window, then reconnect and verify recovery through the healthy peer. Confirm
   the VIP on the correct interface and source IP of UDP responses. Record outage
   time and confirm that recovery does not flap ownership.
5. Stop an active exit engine and verify local exit failover and quality rollback.
   Restore both exits. Measure under actual WAN load and compare loss, RTT,
   jitter and directional goodput. Keep the old validated route available until
   the new route meets service objectives.

For migration from V3, run V4 on separate ports and paths, preserving the existing
service as a rollback endpoint. Move users/client addressing or the load balancer
only after both new entries pass acceptance. To return to the old implementation,
withdraw the V4 service address, restore the known previous entry endpoint and
stop the new managed services in a maintenance window. Do not restore an old
Controller database snapshot while newer Agents are live against it. Fence all
writers, restore the database in isolation and reconcile outstanding operations.

See [V4 control plane](V4-CONTROL.md) and [security review](V4-SECURITY.md) for
the supported carriers, hardening and verification status.
