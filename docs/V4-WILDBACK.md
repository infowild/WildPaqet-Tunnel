# WildBack tunnel engine

WildBack is built from the independently licensed [Backhaul v0.7.2](https://github.com/Musixal/Backhaul/tree/v0.7.2), pinned commit `df7966f8f725837a680ea7b90bd37ea52666c277`.
This modified derivative is maintained as part of WildPaqet V4.0.0-rc.2
(2026-12-19) under GNU AGPL v3. The overlays retain the upstream license.
The explicit changes in `deploy/wildback` are applied during staging. The
deployment package contains its complete patched source tree, upstream AGPL
license and dependency lock files in `bin/wildback-source`. The engine runs as
a separate executable under the same managed Agent supervisor as the other
engines. Its patched native protocol requires WildBack at both ends.

## Topology and carriers

In Reverse, the **entry** hosts the native listening
socket and service forwards, and the **exit** initiates the connection. Enter
`entry_host`, `entry_bind`, `tunnel_port`, entry loopback forward, exit target,
probe forward and exit probe destination. The tunnel may reach an exit behind
NAT when its outbound network can reach the entry. The paired Controller workflow
starts the exit client, installs the entry server, and waits for authenticated
probe readiness before ranking the application path. Direct is also available.
The Entry initiates the connection and retains its forward listeners; Exit
hosts the carrier listener and connects to the configured destination. Direct
uses the `internal/wilddirect` overlay and requires the updated WildBack binary
at both ends. Existing reverse configurations retain their native protocol.

| Managed carrier | Service protocol | Transport security |
| --- | --- | --- |
| `wssmux`, `wss` | TCP | TLS with hostname and CA verification |
| `tcpmux`, `tcp` | TCP | Mutual per-socket HMAC authentication. Payloads are plaintext on the native link. |
| `tcp` with `both` | TCP and UDP over TCP | Mutual per-socket HMAC authentication. Payloads are plaintext on the native link. |
| `wsmux`, `ws` | TCP | Plain WebSocket with native authentication. Use a trusted private link. |

Choose WSS for confidential Internet-facing links. Provide a certificate and
key on the listening server and a CA file on the dialing peer (or use its
trusted system roots). The certificate's name must match the dial address; the
installer-generated certificate includes the declared management address and
`tunnel_host`. Raw TCP and WebSocket modes require a separately protected
network when confidentiality is necessary. Native UDP-only Backhaul mode is
excluded from the managed carrier list because it cannot carry the shared HTTPS
probe; TCP mode can forward both datagrams and TCP traffic. The native protocol
enables UDP on mapped forwards in Reverse when `both` is selected, including the loopback
probe port. Direct uses individual TCP and UDP mappings and keeps the probe TCP-only.
All generated forwarded listeners bind IPv4 loopback and can be
exposed through the existing stable TCP/UDP route or entry group mechanism.

## Changes to the pinned upstream engine

- Verified WSS TLS, explicit optional CA file, TLS 1.2 minimum and cancellable
  dial operations. Reject unexpected HTTP paths, enforce header deadlines and
  size limits, reject WebSocket requests with browser Origin headers, and use
  constant-time credential comparisons.
- Mutual fresh-nonce HMAC-SHA256 authentication on every raw TCP control and
  pool connection. No shared credential is emitted in the native control
  marker or token-error logs. Patched TCP peers are wire-incompatible with
  unmodified Backhaul. HMAC protects peer authentication, and TCP payloads
  still require a protected link when confidentiality is needed.
- Replace unbounded load-driven pool resizing with a configured target, bounded
  in-flight dialers and periodic replenishment. The Controller's measured pool
  trials, quality guards and rollback govern size changes. Streams remain on
  their native established connection during changes.
- Disable automatic host tuning, profiling and public native monitoring in
  managed configurations. Validate roles, forwards, credentials and TLS files
  before starting. Use a private, periodically updated atomic JSON status file
  for native idle pool, configured target, active handler counts and directional
  transferred bytes. The controller displays these beside the shared probe
  measurements. The server queue and client pool are observed independently.
- Build the separate module using the pinned Go version and dependency checksums.
  Retain upstream attribution and AGPL source obligations. To rebuild from source
  use `go build -mod=readonly` from the packaged `bin/wildback-source` directory.

## Panel and automated setup

The web panel lists WildBack among engine choices. Select its carrier and
connection direction. For automated installation,
include an ordinary `wildback` tunnel in the inventory and use the `both` protocol
with the TCP carrier only. The installation plan generates a separate native
certificate on each Agent and supplies the correct TLS CA paths. See
[V4 automation](V4-AUTOMATION.md).

This is a managed derivative with discrete process, dependency and confidentiality
boundaries. Application quality measurements, paired deployment rollback,
connection pooling, failover and entry HA use the common WildControl mechanisms.
