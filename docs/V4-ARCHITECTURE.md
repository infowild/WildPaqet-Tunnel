# WildPaqet V4 — multi-engine tunnel management

Status: managed deployment, live telemetry, multi-exit failover, redundant
controllers and entry groups. Base: `wild-paqet-v3`.
See [V4 control plane](V4-CONTROL.md) for implemented interfaces and verification.

## Architecture decision

Keep four independently versioned data-plane engines under a Go control plane.
WildPaqet already has KCP over crafted TCP, TLS direct, HTTP/2 and Noise stealth,
session pools and endpoint circuit breakers. WildGuard (HopGuard) adds multiplexed TCP/TLS
and WebSocket transports, pooled sessions and sustained probes. WildSpeed (Rakhsh) adds
carrier diversity, multiple peers, routing and lane management. WildBack (Backhaul)
adds reverse TCP/UDP forwarding, multiplexing and verified WebSocket TLS. Each engine
must run a compatible implementation at both ends of its links.

Upstream interfaces and licenses:

- [HopGuard](https://github.com/SamNet-dev/hopguard) — Apache-2.0. Evaluate its
  configuration, status and probe APIs against a pinned release.
- [Rakhsh](https://github.com/CluvexStudio/rakhsh) — AGPL-3.0-only. Integrate as
  an independently installed executable. Review redistribution and source
  availability obligations before bundling or modifying it. Its documented
  `status --json`, `check`, speedtest and local control socket are useful
  starting points. See [control reference](https://github.com/CluvexStudio/rakhsh/blob/main/CONTROL.md)
  and [link policies](https://github.com/CluvexStudio/rakhsh/blob/main/LINKS.md).
- `core/` — MIT-licensed WildPaqet Go core. Preserve V3 YAML and wire defaults.
- [Backhaul](https://github.com/Musixal/Backhaul/tree/v0.7.2) — AGPL-3.0.
  Build the hardened WildBack derivative as a separate executable with its
  complete corresponding source in the operator archive. See [WildBack](V4-WILDBACK.md).

Individual carrier availability and config fields must be verified against the
installed engine version. Similar carrier names do not imply wire compatibility.

### Reviewed upstream snapshots

The source trees were inspected at HopGuard 1.0.0 (`45797517002981c157531432aea1fcf151ad4e6f`)
and Rakhsh 0.2.0 (`c65495ab3ef363a7ff3aa58a39dabb82b86fc0fc`). These are
source review references. Staging verifies the official pinned release assets.

| Engine | Source-confirmed candidate carriers | Integration points |
|---|---|---|
| WildPaqet | KCP/raw TCP, TLS direct, H2, stealth | Go YAML validation, private JSON status file and common application probe. |
| HopGuard | `tcp-mux`, `tcp-tls`, `ws-mux`, `wss` | TOML, `run`, `probe`, JSON `/status`, Prometheus `/metrics`. Use the local API only. Its status snapshot can contain a pairing token. |
| Rakhsh | TCP, TLS, WS/WSS, QUIC/v2, KCP, fake TCP, L2 TCP, ICMP and Shabdiz datagram families | TOML, `check`, `run`, `status --json`, `speedtest --json`, paired `doctor` process. |
| WildBack | Reverse `tcp`, `tcpmux`, `ws`, `wsmux`, `wss`, `wssmux` | Pinned Backhaul v0.7.2 with patched mutual TCP authentication, verified WSS TLS, bounded pools, config check and private status file. |

HopGuard's `ProbeResult` contains frame counts, cutoff, p50/p95 and a throughput
estimate, but no independent upload/download measurements. Its native score is
not directly comparable with Rakhsh's doctor verdict. Rakhsh's doctor records
handshake/hold state, directional goodput and RTT samples. Use these native
reports for diagnostics and a common bounded workload for ranking the engines.
Rakhsh's manifest requires a sibling Shabdiz source checkout for source builds;
pin both repositories or use verified upstream release artifacts.

```mermaid
flowchart TD
  UI[Web panel] --> API[Control API]
  API --> DB[(Configuration and measurements)]
  API --> Scheduler[Jobs and route recommendations]
  Scheduler --> A[Node agent A]
  Scheduler --> B[Node agent B]
  Scheduler --> C[Node agent C]
  A --> EA[Engine adapters]
  B --> EB[Engine adapters]
  C --> EC[Engine adapters]
  EA <-->|Tunnel traffic| EB
  EB <-->|Tunnel traffic| EC
```

The controller owns desired state, history and jobs. Agents own local execution,
report observed state, and communicate outbound over an authenticated management
channel. Established tunnels remain operational during controller outages.
Use a dedicated management endpoint and per-node credentials, separate from
tunnel secrets. An agent can be colocated with the controller on a single host.

## Domain model

| Resource | Primary fields |
|---|---|
| Node | ID, name, management identity, addresses, capabilities, last seen |
| Engine | kind, installed version, verified carrier/config capabilities |
| Link | source, destination, engine, carrier, direction, endpoint, desired revision |
| Tunnel | ingress, destination, TCP/UDP semantics, forwards, ordered links, policy |
| Probe run | source, destination, candidate, time, workload, measurements, result |
| Job | ID, operation, desired revision, state, per-node outcomes |

The topology is a directed multigraph. Multiple candidates may connect two
nodes. A multi-hop route must have compatible ingress/egress forwarding at
each intermediate node and pass an end-to-end measurement before activation.

## Engine adapters

Define one adapter per engine for version/capability discovery, config rendering
and validation, start/stop/reload, status, logs and authenticated probes. Run
fixed executables with structured arguments. Store secrets separately and redact
configuration responses and logs. Each managed instance has its own config,
private status endpoint and bounded log. The agent supervises the native child
process and persists desired state; optional legacy units remain externally
managed. Validate candidate ports before process start. Raw carriers require
matched native configuration and host capability validation.

Apply paired configs as durable jobs: validate and start the receiver first,
then validate and start the sender, verify application traffic, and only then
mark the candidate active. On failure remove the new instances. A separate
stable route listener selects among verified candidates and preserves healthy
flows during revision changes. Interrupted jobs resume from the persisted phase.

## Route testing and recommendation

Test only enrolled peers, using temporary isolated instances and authenticated
echo/transfer endpoints. Record results for each directed node pair and actual
engine/carrier/address/port combination. Compare equivalent payload sizes,
connection counts and time budgets. A TCP handshake or ICMP response is useful
for triage but insufficient to rank a tunnel.

Stages:

1. Check host, interface and candidate capability, then establish an authenticated
   tunnel session and verify forwarding.
2. Send sequenced messages and validate their contents over the candidate. Record
   completion rate, RTT distribution, jitter, and interruption reason.
3. Measure sustained application goodput separately in both directions. Bound
   bytes, duration and concurrency to limit impact on existing users.
4. Repeat samples over time and under controlled load. Record sample age and
   workload, and distinguish application probe loss from IP packet loss.
5. Rank eligible candidates by explicit policy (balanced, latency or throughput),
   display component scores, and retain failed/incomplete probes in history.

The scoring implementation accepts complete aggregated measurements and
produces normalized scores. Thresholds are policy targets, pending remote field
calibration. The agent performs authenticated lightweight health checks and
sequential quality probes. An automatic optimization switch requires fresh
measurements, multiple consecutive wins, improvement margin and cooldown;
new flows switch first and a failed follow-up measurement restores the previous
candidate. A measurement-driven pool trial stages a separate revision before
adding it to the route. Cross-engine flow resumption requires explicit protocol
support and a proven handoff mechanism; existing healthy flows stay pinned.

## Web panel

- Overview: nodes, link health, bandwidth, active streams, events and jobs.
- Nodes: enrollment, engine capabilities, versions, resources, interfaces.
- Tunnels: create/edit, choose engine and carrier, endpoint and direction,
  forwards, route links, lifecycle actions, validation and rollback.
- Path lab: choose two or more nodes, build directed test matrix, run bounded
  measurements, compare candidates and select recommendation.
- Monitoring: per-link RTT/jitter/loss/goodput, traffic, resource usage and logs.
- Settings: engine-specific validated settings, backups, access control, alerts,
  update versions and management certificates. Provide advanced config editing
  with secret redaction, diff, validation and revision history.

Current panel authentication uses HTTPS, a bearer admin token kept in page
memory and distinct credentials per enrolled agent. The controller persists
jobs and tunnel phase state in an atomic private JSON file; the agent stores
managed manifests and route specs. The provided systemd roles run under separate
service accounts. Panel-generated enrollment credentials are persisted as hashes
and can be revoked. In HA mode, PostgreSQL transactions coordinate controller
replicas and share desired state and recent observations. Each Agent can fail
over between the replicas of its configured cluster. Entry groups provision a
common IPv4 listener across multiple Agents. Authenticated active-path checks
establish local readiness. Keepalived or a provider L4 load balancer can then
deliver traffic to a ready entry. The multi-server route protects the listener
on each entry across multiple compatible exit paths. Operator/viewer roles,
alerting, long-term metrics retention and automated multi-hop topology deployment
remain future extensions. See [HA deployment](V4-HA.md) for the database,
networking and site acceptance requirements.
The [automated setup](V4-AUTOMATION.md) generates fleet profiles and deploys
the roles over trusted SSH, then verifies paired tunnels, routes and HA readiness.

## Delivery milestones

1. Architecture, engine capability model and deterministic recommendation logic.
2. Agent enrollment, authenticated API, durable inventory, read-only panel.
3. Engine adapters and lifecycle/config jobs, initially WildPaqet, then upstream
   engines at pinned versions. Add integration fixtures and rollback tests.
4. Real path testing, directed matrix, history and panel recommendations.
5. Route selection, multi-hop forwarding and failover with lab validation.
6. Migration from V3, packaging and release acceptance tests (Linux deployment,
   mixed engine compatibility, stalled link, controller outage, rollback).

For this branch, continue using V3 data-plane defaults until field measurements
justify changes. Validate both peers before changing any wire-visible setting.
