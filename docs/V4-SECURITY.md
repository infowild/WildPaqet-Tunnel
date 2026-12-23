# WildPaqet V4 release candidate security review

Initial review date: 2026-12-19. Scope: V4 Go code, Controller/Agent HTTPS API, browser
panel, paired engine lifecycle, redundant controllers and entries, installer and
systemd definitions. The pinned HopGuard and Rakhsh executables were exercised
through their native interfaces and checked against upstream release digests.
Their complete third-party source and dependency trees were outside this Go
source audit. This is a repository and isolated-lab review.

## 2026-12-21 — security-rebuilt native engines and panel enrollment

The OSV scan of the original HopGuard v1 and Rakhsh v0.2.0 lockfiles identified
known vulnerable versions of LRU, Snow, Curve25519-Dalek, serde_json and URL.
The source build now pins the original upstream commits, updates Ratatui to
0.30.2 and LRU to 0.18.5, Snow to 0.10.3, Curve25519-Dalek to 5.1.0,
serde_json to 1.0.157 and URL to 2.5.9. The pinned release lockfiles and
corresponding source are included in the complete archive. The OSV audit of
these lockfiles reported zero vulnerability advisories. Four Rakhsh entries
concern maintenance status (chrono, paste, pin-utils and proc-macro-error2).
The audit gate reports those entries and fails on other advisories.

Advisories consulted include [RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002.html),
[RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253.html),
[RUSTSEC-2026-0626](https://rustsec.org/advisories/RUSTSEC-2026-0626.html),
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html),
[RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html),
[RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html),
[RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html) and
[RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html).

Generated WildSpeed configurations explicitly enable full authenticated Noise
encryption. WildGuard's TCP-mux and WS-mux and WildBack's TCP, TCP-mux, WS and
WS-mux carriers authenticate peers and carry plaintext application payloads.
The panel describes this distinction at carrier selection. Applications that
require tunnel-level confidentiality can select the corresponding TLS carriers.

Panel SSH enrollment is admin-only and uses a separate root installer with a
private Unix socket and kernel peer-UID checking. Host keys are independently
verified and strictly pinned before authentication. Submitted passwords and keys
are passed through anonymous memory during SSH bootstrap. Target privileges and
supported architecture are checked before authorizing the persistent key. The generated
management identity, CA material and verified archive cache remain root-private.
Enrollment and fleet upgrades share a lock. Tests exercise password and encrypted
private-key login through a real isolated OpenSSH server, incorrect credential
and host-key rejection, custom SSH ports, mode restrictions, retry, socket
authorization, browser credential clearing and verified archive caching.

Bulk-transfer recovery verifies the published release digest and compares its
binary manifest to the private archive. Private profile fragments are sent via
authenticated SSH stdin and each complete file is checksummed. Server cleanup
checks fleet and node ownership before uninstalling the remote Agent, preserves
unrelated operator keys, and releases the ID only after remote and local cleanup.
Its root-private recovery record enables retry after interruption.

The security scans cover published advisories for the exact checked dependency
versions. Real WAN acceptance and ongoing updates remain part of deployment.

Panel fleet updates accept a V4 release tag only after an administrator checks
the official published release list. The installer downloads from fixed GitHub
repository paths and verifies the API asset digest, archive checksum and
architecture manifest. Update state is root-private and the privileged worker
runs as a bounded systemd transient service. A fleet-plan lock serializes
installation and upgrade operations, and a root-owned maintenance marker blocks
mutations on the initiating Controller during its update. The update worker
reuses the verified fleet coordinator, including activation rollback and
readiness checks.

## Executive summary

The highest-priority actionable finding was the outdated Go HTTP/TLS stack and
network/compression dependencies. The initial source-level `govulncheck` scan
reported nineteen reachable advisories, in addition to imported-package and
module-level findings. The Go toolchain and affected dependencies were updated.
The subsequent Windows and Linux source scans reported `No vulnerabilities found`.
The HA changes enforce a shared transaction before management success and require
verified database TLS. Local entry readiness is independent of the management
plane. Production installation still depends on a fenced synchronous database,
trusted management network, protected server credentials and site acceptance.

## Findings addressed

### SEC-01 — High — known reachable dependency vulnerabilities

Rule: GO-DEPLOY-001 / GO-SUPPLY-001. Location: `core/go.mod:3-35`.

Initial evidence included Go 1.26.6, `golang.org/x/net` v0.56.0,
`github.com/andybalholm/brotli` v1.0.6 and `github.com/klauspost/compress` v1.17.4.
Advisories included [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052),
[GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051),
[GO-2026-6888](https://pkg.go.dev/vuln/GO-2026-6888) and
[GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865). Reachable HTTP and compressed
traffic paths could be affected by resource exhaustion or malformed input.

Resolution: Go 1.26.12, x/net v0.65.0, x/crypto v0.62.0, x/sys v0.51.0,
gopacket v1.7.2, brotli v1.2.7 and compress v1.20.2. Module checksum verification
remains enabled and the CI job runs `govulncheck`. Repeated regression, Linux
transport and race tests passed after the upgrades. The scan is time-sensitive
and scoped to the Go build and known Go vulnerability database entries.

### SEC-02 — High — conflicting Controller writes or stale credentials during HA

Location: `core/internal/control/postgres.go:54` (`databasePoolConfig`), `:142`
(`ready`), `:218` (`authorizeReport`), `:239` (`serveTransaction`);
`core/internal/control/agent.go:102` (`exchangeReport`).

Risk: separate local JSON files or independent primaries would allow conflicting
operations and stale node authorization. A response emitted before state commit
could dispatch an operation lost on controller failure.

Resolution: a common PostgreSQL state document, row locking for mutations,
buffered responses until commit, cluster credential fingerprint, TLS hostname
verification for every database endpoint, read-write database sessions, and
the configured cluster ID checked by Agents. The database schema uses a
dedicated login with only schema usage and table read/insert/update grants.
Invalid agent credentials are checked before acquiring the mutation lock, and
checked again against the locked state. A missing shared store returns 503.
Controller failover, concurrent enrollment and cross-replica revocation were
tested against real TLS PostgreSQL. A controlled synchronous-standby promotion
preserved the committed job. Production database failover must fence the old
primary and enforce synchronous replication, as specified in the HA guide.

### SEC-03 — Medium — unbounded or invalid management input and placeholder secrets

Rules: GO-HTTP-001 / GO-HTTP-002 / GO-CONFIG-001. Locations:
`core/cmd/wildcontrol/main.go:40`, `:71`, `:217`, `:278`;
`core/internal/control/controller.go:100`, `:230`, `:305`;
`core/internal/control/postgres.go:152`.

Resolution: 16 KiB HTTP header budgets, request deadlines, 1 MiB strict JSON
body decoding, bounded shared DB concurrency and SQL deadlines, inventory and
report validation, safe ID allowlists, and rejection of template placeholders
and whitespace in credentials. Both the panel and API return no-store headers.
Service preflight checks the actual TLS key and certificate under the designated
unprivileged service account. Random unique tokens remain required. A trusted
authenticated Agent can still report false local observations or generate load,
so management access is restricted to the private fleet network.

### SEC-04 — Medium — elevated installation and local process exposure

Rules: GO-SUPPLY-001 / GO-CONFIG-001 / GO-INJECT-002. Locations:
`scripts/install-v4-service.sh:55-94`; `deploy/systemd/*.service`;
`core/internal/control/managed.go:91`, `:181`.

Resolution: the installer verifies checksums on private root-owned copies,
rejects symlinked binary/config files, serializes installation, preflights
configuration as the role account and deploys controlled paths. The units use
separate role identities, private state directories, restrictive umask,
NoNewPrivileges, protected system/home/kernel resources and scoped capabilities.
Agent execution uses a locally configured engine allowlist and structured
arguments. The Agent retains networking capabilities needed by native engines.
Upstream release digests are pinned in `scripts/stage-v4-linux-amd64.sh`.
The outer deployment archive digest should be transported through a trusted
channel. A checksum alone does not establish publisher authenticity.

### SEC-05 — Medium — VIP misdelivery, stale health or unsafe VRRP configuration

Locations: `core/internal/control/entry_health.go:38`, `:95`;
`core/internal/control/route_udp.go:40`;
`core/internal/control/vrrp.go:26`.

Resolution: readiness is loopback-only, requires a current verified active
route, recent authenticated health and the relevant listeners, and refuses
redirects and proxy use. IPv4 packet destination information pins UDP replies
to the actual VIP. VRRP generation validates IP/subnet, peer, interface, route
identifier and local health endpoint, with mandatory unweighted readiness,
source/TTL checks and a non-root script user. Group status exposes conflicting
observed VIP ownership. A private namespace lab demonstrated real VIP transfer
following hard termination of the active entry Agent and successful new TCP
and UDP exchanges on the peer, followed by no-preemption recovery.

### SEC-06 — Low — browser content and secret handling

Rules: JS-XSS-001 / JS-CSP-001 / JS-STORAGE-001. Locations:
`core/internal/control/web/panel.js:1-23`, `:128`;
`core/internal/control/controller.go:280`;
`core/internal/control/inspection.go:58`.

The panel assigns API data with `textContent` and DOM construction. It keeps
the admin token in page memory, clears it on logout, has no third-party scripts,
rejects fetch redirects and sends an HTTP Content Security Policy prohibiting
inline scripts, cross-origin connections and framing. Native inspection redacts
recognized secret keys and sensitive log lines. Redaction is best-effort for
arbitrary native config formats and engine-generated log messages. Protect the
panel and underlying logs as sensitive administrative interfaces.

## Operational trust boundaries and residual risk

| Priority | Boundary and risk | Deployment control |
| --- | --- | --- |
| High | Database administration and standby promotion can undo or fork management state. | Use a dedicated TLS database per fleet, least-privilege app login, encrypted backups, synchronous durability, externally orchestrated fencing and tested restore. |
| High | The admin token grants full tunnel and native-config control. A compromised Controller or administrator can direct traffic to unwanted destinations or operate privileged native engines. | Strong unique credentials, private management segment or authenticated VPN, restricted administrator access and hardened controller hosts. The current panel has one admin authority. |
| High | Native engines and their dependencies have their own attack surfaces. Some local telemetry APIs expose sensitive native status, and loopback can be reached by local processes. | Keep native telemetry on trusted dedicated hosts, restrict local access as appropriate and monitor upstream advisories. Do not expose native metrics or probe administration publicly. |
| Medium | VRRP can split under peer-network partition or on a hostile shared L2 segment. Peer source/TTL checks limit off-segment traffic but provide no cryptographic fencing. | Dedicated trusted L2, strict protocol-112 peer ACLs, provider support for floating addresses. For partition-prone networks, use an externally fenced IP or service-aware redundant provider LB. |
| Medium | New sessions can establish after entry takeover. Established cross-entry TCP/UDP sessions may be lost because their state belongs to the failed host. | Design client reconnection, application retry and service health checks, and measure the actual site recovery objective. |
| Medium | One transactionally locked state document per cluster can contend or grow with job history and fleet size. A malicious enrolled node can consume resources and provide inaccurate observations. | Private management network, monitor DB contention/storage, tune heartbeat scale, secure each Agent identity, and revoke compromised nodes. |

Do not publish the packaged independent executables without satisfying their
upstream license requirements. Use a controlled distribution channel for the
operator's server installation. The [HA guide](V4-HA.md) specifies the required
database, network and TLS setup, and the site acceptance procedure.

## Verification

The release candidate has been checked using `go test`, `go test -race`,
`go vet` and `govulncheck`. The full Linux core suite and repeated control-plane
tests passed. The AMD64 package was built and its outer and inner checksums
verified. The ARM64 Controller/Agent was cross-compiled. The installation script
was executed for all three roles in a private Linux mount namespace using the
archive, and correctly rejected a tampered binary without replacing the installed
one. All three unit files passed `systemd-analyze verify`. The test intercepted
the service-manager reload to avoid changing the host. The HAProxy example
passed configuration validation with HAProxy 3.2.25. A real browser session
against a local Controller fixture created an entry group, displayed readiness
and owner/standby status, and queued removal for both members with zero console
warnings or errors.

The packaged RC binaries passed a real TLS PostgreSQL synchronous standby
promotion test, including Controller process termination with a pending job and
cross-replica revocation. In the four-Agent, four-network-namespace lab, all three
native engines forwarded real traffic, and Keepalived 2.3.4 transferred the entry
VIP after the active Agent was hard-killed in about 3.25 seconds. Fresh TCP and
source-correct UDP exchanges succeeded via the new owner. Entry forwarding
continued while the Controller was unavailable, and the original entry recovered
as standby. The separate three-Agent native tests also passed paired deployment
rollback, exit failover, pool trial and redacted inspection.

WAN performance, target-system service startup, site-specific routing policies,
infrastructure failover and external exposure require acceptance on the target
servers before production traffic is moved.

## RC2 WildBack and fleet installer verification

The Backhaul v0.7.2 source review found that upstream WSS bypassed server
certificate verification and that raw TCP pool association relied on the source
address after the control session was established. WildBack verifies the WSS
certificate and host name (including optional private CA trust) and authenticates
every raw TCP socket with a versioned, mutual fresh-nonce HMAC exchange. It removes
native token logging, bounds concurrent pool replenishment and disables automated
host tuning and exposed native monitoring. Raw TCP still carries plaintext payloads,
and WS carries an unencrypted bearer credential. Use verified WSS for confidential
public paths, or protect those carriers on a trusted private network.

The full Linux Go suite, repeated control tests, race checks, vet and vulnerability
scans of both the control/core and packaged WildBack source passed. Module checksums
were verified. An authenticated native network test exercised all six managed
WildBack carriers, rejected an unauthenticated raw socket from the same source
address, rejected an untrusted WSS certificate and rolled back both instances,
verified native TCP/UDP and telemetry on all four engines, and confirmed
mixed-engine route failover and WildBack lifecycle operations.
The RC2 browser test verified the WildBack carrier-specific protocol options,
submitted a reverse TCP/UDP tunnel to a local Controller and confirmed the
pending job on the exit node with zero browser warnings or errors.

The inventory-driven one-command setup was also tested in seven isolated Linux
host environments with actual Controllers, Agents, native engines, TLS PostgreSQL,
HAProxy and Keepalived processes. Test adapters implemented SSH transport and
service-manager invocation in the local namespaces. The test verified schema
initialization, role installation, enrollment, paired provisioning, repeatable
provisioning without duplicate jobs, and real TCP/UDP service recovery after
Controller and active-entry outages. The preceding RC's separate database
promotion experiment tested synchronous standby promotion. Site-level database
fencing, SSH access to target hosts and the target systemd services remain deployment
acceptance requirements. A separate isolated OpenSSH server smoke test verified
strict host-key authentication, remote privilege and architecture preflight, real
SCP uploads, extraction, remote checksum validation, cleanup and rejection of an
unknown host key. Native AMD64 tests passed, and the RC2 WildControl and WildBack
executables cross-compiled for ARM64. The release workflow includes equivalent
ARM64 native package tests and gates V4 tag releases on their success.

## RC3 panel-first setup, certificates and multi-location services

The installer can provision an empty fleet with per-node peer addresses and
probe credentials. Those profiles are validated at Controller startup and bound
to the HA configuration fingerprint; probe credentials are omitted from
inventory, public tunnel settings and job history. The Controller allocates
internal listener ports and persists multi-port service batches before dispatch.
Public service listeners are queued only for candidates that complete end-to-end
verification, and existing management ports and pending service listeners are
reserved against conflicting automatic deployments.

Public panel HTTPS uses Certbot's HTTP-01 standalone issuance with a named
certificate lineage, a private root-owned combined PEM readable by the Controller
account, and a renewal hook limited to that lineage. The hook verifies the
certificate chain, hostname and matching private key before atomic replacement;
it restores the previous certificate if the Controller restart fails. The
management service continues using normal HTTPS certificate verification.
Actual public issuance requires the operator's registered DNS name to resolve to
the intended Controller and its TCP 80 challenge endpoint to be reachable.

The RC3 browser test submitted a single tunnel, a two-location, two-port service
and a single-candidate publication job with no console errors or warnings. A
three-host isolated Linux network exercised empty-fleet installation and actual
automatic configuration of all four engines, including WildBack WSS. It then
published multiple independently verified TCP/UDP service ports and confirmed
location failover on one port while the other remained usable. A separate
isolated certificate fixture tested initial deployment, trust and hostname
verification, key permissions, renewal replacement and rejection of a wrong
domain using real certificates from a simulated issuer. Production ACME issuance
and WAN performance remain target-site acceptance checks.
