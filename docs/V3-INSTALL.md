# WildPaqet v3 installation

v3.4 uses a real full-duplex HTTP/2 `CONNECT` request over TLS 1.3 on normal kernel TCP. Smux runs inside HTTP/2 DATA frames. It does not use WebSocket. Legacy direct TLS and raw KCP/pcap remain compatibility choices.

## Build and install

Run the v3 manager as root, then choose `0 → 8` to build this branch on every Iran and Kharej host:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/infowild/WildPaqet-Tunnel/wild-paqet-v3/wildpaqet.sh)
wildpaqet
```

Do not use an older release binary with a `protocol: tls` configuration.

The source installer checks the Go version required by `core/go.mod`. If the
distro compiler is too old, it first tries Go's toolchain switching and then
falls back to a checksum-verified official Go archive under
`/opt/wildpaqet-go`. It does not replace the system Go installation, and the
manager's full uninstall option removes this isolated toolchain.

## Four Kharej servers

On each Kharej host:

1. Choose `2 → v3 HTTP/2-covered TLS`.
2. Use TCP port `443` when it is free.
3. Use a publicly trusted certificate and a DNS name that resolves to the server. A self-signed certificate is retained for testing but is visible to an active probe. The wizard reuses a still-valid public certificate for the domain you enter, or requests one from Let's Encrypt with acme.sh/certbot (HTTP-01 on TCP/80) and then locates the issued files automatically.
4. Use the same certificate name and 32+ character shared secret on all four servers. The wizard then derives the same opaque HTTP/2 cover path automatically. The path is pairing metadata, not an authentication secret.
5. Point `decoy_url` at a real local website such as `http://127.0.0.1:8080`. Without it the endpoint answers every path with a web-server 404 page - unremarkable, but a certificate-bearing domain that serves nothing is still something an active prober can notice. Backend outages return a 502 page, never a shared welcome page.
6. Keep each private key on its own server.
7. Copy the `WPQ4` pairing code printed by the wizard. A code that carries a certificate chain is longer than a terminal can accept on one line, so it is printed as a block of 120-character lines that ends with `WPQEND`; copy the whole block. It is also saved beside the certificate as `pairing-code.txt`, which can be copied to Iran with `scp` instead.

The core reloads certificate/key files when they change, so Certbot or another ACME client can renew them without a Paqet restart.

For a server configured before manager v9.1, update the manager and choose
`2 → Export pairing code for an existing v3 server`. The pairing code contains
only public bootstrap data; it never
contains the shared secret or `server.key`.

On Iran:

1. Choose `3 → v3 HTTP/2-covered TLS`.
2. Select `Paste pairing code(s)` (the default).
3. Paste one code from each Kharej server, then submit an empty line. A wrapped code is pasted as a whole block including its `WPQEND` line, and the path of a `pairing-code.txt` copied from Kharej is accepted in place of a paste.
4. Choose the outer connections per Kharej. Four is the recommended default.
5. Enter the shared secret once and choose Port Forward or SOCKS5.

The Iran wizard validates each certificate name, expiry, cover path and SHA-256
fingerprint, imports the endpoints, and creates the protected CA bundle
automatically. Manual certificate transfer remains available through the
`Use an existing CA bundle` option:

```bash
install -d -m 700 /etc/paqet/tls
cat kharej-1.crt kharej-2.crt kharej-3.crt kharej-4.crt > /etc/paqet/tls/kharej-ca-bundle.crt
chmod 600 /etc/paqet/tls/kharej-ca-bundle.crt
```

Manager v9.5 creates four outer connections per endpoint by default and distributes new streams round-robin. Four endpoints therefore use `transport.conn: 16`. A background supervisor recreates a closed pool slot without waiting for new user traffic. HTTP/2 connections have jittered startup, keepalive and maximum age. Rotation installs the replacement first and drains existing streams from the old connection. After three consecutive dial failures, an endpoint circuit opens for 30 seconds; cooldown grows up to five minutes, and only one half-open probe is allowed.

Choose two connections per endpoint for low traffic, four for balanced traffic, or eight for high concurrency on a larger Iran VPS. More connections reduce the head-of-line impact of loss on one outer TCP flow, but they do not repair a poor route or create bandwidth. Size the Iran host by simultaneous throughput, not registered users; use a 1-vCPU/1-GB VPS only for testing and load-test production starting around 4 vCPU / 4 GB.

## H2 throughput and tuning keys

v3.2 fixes an upload/download asymmetry that was caused by HTTP/2 flow control
rather than by the link. Go's HTTP/2 server defaults both of its receive windows
to 1 MiB while its transport defaults the reverse direction to 1 GiB connection
and 4 MiB stream. Because a window bounds in-flight bytes to `window / RTT`, a
single upload flow on a 100 ms path was capped near 84 Mbps no matter how much
bandwidth the servers had, while downloads on the same connection were not.

The manager writes these defaults under `transport.tls` for H2:

| Key | Default | Effect |
|---|---|---|
| `smuxbuf` | `4194304` under 2 GiB RAM, else `8388608` | smux session buffer, and the HTTP/2 client-to-server receive window on the server |
| `streambuf` | Iran client: `524288`. Kharej server: `262144` under 2 GiB RAM, else `524288` | per-stream receive window with smux v2 |
| `smux_version` | `2` in `h2` mode, `1` in `direct` mode | v1 has no per-stream flow control and ignores `streambuf` |

Each side advertises its own `streambuf`. The client setting controls downloads
to Iran and the server setting controls uploads to Kharej. Theoretical
per-flow ceilings for the stream window are:

| Round trip | 512 KiB | 256 KiB |
|---|---:|---:|
| 60 ms | ~70 Mbps | ~35 Mbps |
| 100 ms | ~42 Mbps | ~21 Mbps |
| 180 ms | ~23 Mbps | ~12 Mbps |

Other windows and the network can lower actual throughput. Each user flow uses
one outer connection. Increasing `transport.conn` can help concurrent flows
without raising the window of an individual flow.

On a low-memory Iran client, 4 MiB of `smuxbuf` holds eight full 512 KiB
stream windows. The previous 256 KiB setting left room for sixteen. When
unread data fills the shared buffer, every stream on the outer connection can
stall. Compare download speed and latency under representative load when
choosing a window.

The same window is also a latency cost. smux multiplexes every user connection
onto one TCP stream, so whatever a bulk transfer has outstanding sits ahead of
every other stream on that connection. Worst case that is `streambuf / link
rate`: 4 MiB on a 100 Mbps link is 335 ms. Both ends set `TCP_NOTSENT_LOWAT` to
128 KiB, which should keep the real figure far below that by stopping the sender
from parking a whole window in the socket buffer; confirm on a busy tunnel with
`ss -tim dst <kharej-ip> | grep -o 'notsent_lowat:[0-9]*'`. If latency rises
under load, try a lower `streambuf` on the receiving side of the busy direction.
The wizard reports the configured window and the shared buffer ratio.

`streambuf` stops at 8 MiB deliberately. The outer TCP connection's own receive
window is the next ceiling, and the network optimizer holds it at 8 MB so hosts
keep advertising the stock TCP window scale of 7; raising `streambuf` past that
only moves the stall one layer down. Going above ~640 Mbps per flow at 100 ms
means raising `net.ipv4.tcp_rmem`, which advertises wscale 8 or more and gives
passive TCP fingerprinting something to key on.

Worst-case memory on the Kharej side is about `2 x smuxbuf x conn` (smux buffers
plus the HTTP/2 receive window), so 16 outer connections at 8 MiB is roughly
256 MiB. The wizard prints this budget and warns when it exceeds a quarter of
the host's RAM; lower `conn` or `smuxbuf` on a small VPS.

**Both ends must run the same core build.** `smux_version: 2` is not compatible
with an older peer and a mismatch fails the connection rather than degrading
quietly. Rebuild with `0 -> 8` on every Iran and Kharej node before restarting.
The installer fills missing keys using the role-specific manager defaults
and still replaces the recognized legacy buffer pairs. On low-memory clients
with a custom `smuxbuf` below 4 MiB, the installer still fills a missing
`streambuf` with 256 KiB. An existing H2 client with explicit
`smuxbuf: 4194304` and `streambuf: 262144` keeps those values.
To try the new download window on that client, set `streambuf: 524288` and
restart that service. Test the same download before and after the change.

Compare a single-flow and a parallel download on the same path:

```bash
iperf3 -c <target-through-tunnel> -t 30 -R
iperf3 -c <target-through-tunnel> -t 30 -R -P 16
```

If parallel traffic scales, test a different receive window on the same path
to check whether it limits the single-flow result.

## Security model

- The server enforces TLS 1.3. The client offers a browser-compatible TLS range and negotiates TLS 1.3 with a uTLS ClientHello.
- Visible SNI and ALPN `h2` are followed by the standards-required HTTP/2 preface, SETTINGS and DATA frames.
- The server certificate is verified against the configured CA bundle or system trust store.
- HTTP/2 cover mode requires SNI. A publicly trusted certificate is recommended for active-probe resistance.
- Ordinary requests reach the configured local website. Without `decoy_url` the server answers `/` with a default page whose nginx version, date and `ETag` are derived from this install's own secret, and every other path with that build's 404 - so no two deployments answer alike. Unauthenticated CONNECT receives 405, the way an origin server that does not proxy would answer, and backend errors return 502. None of these expose Go's own default bodies or a missing `Server` header.
- `padding: true` (both ends, off by default) varies the length of small records so an idle tunnel stops emitting a fixed-size heartbeat.
- `mode: stealth` replaces the whole cover with a Noise handshake that looks like random bytes and answers nothing without the secret. Use it when the HTTP/2 cover itself is filtered.
- An encrypted HMAC bearer token binds the opaque path, timestamp and random nonce.
- Timestamps outside a two-minute window and reused nonces are rejected before smux starts.
- Authentication and ALPN negotiation fail closed.
- `WPQ4` pairing codes contain no shared secret or private key. The shared secret is entered separately on Iran.

This cover reduces protocol-level fingerprints but cannot guarantee that an IP will never be filtered. Use multiple Iran and Kharej nodes for production availability, and test from the networks you actually serve.

Keep the Iran and Kharej clocks synchronized with systemd-timesyncd, chrony, or another NTP client. Do not expose the shared secret in tickets or screenshots.

## Firewall

v3 uses normal kernel TCP. Do not install the pcap transport's `NOTRACK` or TCP RST-drop rules on the TLS port. The v3 wizard only opens an ordinary TCP input rule.


## v3.4.1 resilience update

Read [V3-RESILIENCE.md](V3-RESILIENCE.md) before upgrading. Explicit `tls.mode`
is now required: preserve `direct` for existing legacy peers, or use `h2` on
both sides for the real HTTP/2 carrier. Do not silently change old peers.
The heartbeat remains wire-compatible with the same smux version. The local
smux snapshot supplies per-probe jitter and idle-only NOPs for H2; its wire
format is unchanged. Direct TLS and KCP retain their previous scheduling.
