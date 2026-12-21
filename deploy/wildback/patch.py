"""Apply reproducible WildBack management and security changes to Backhaul v0.7.2."""

import pathlib
import re
import shutil
import subprocess
import sys

root = pathlib.Path(sys.argv[1]).resolve()
overlay = pathlib.Path(__file__).resolve().parent
if (
    subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    != "df7966f8f725837a680ea7b90bd37ea52666c277"
):
    raise SystemExit("unexpected Backhaul revision")


def edit(path, old, new):
    file = root / path
    value = file.read_text()
    if old not in value:
        raise RuntimeError(f"patch context missing: {path}")
    file.write_text(value.replace(old, new))


def instrument(path, fn):
    file = root / path
    value = file.read_text()
    value = value.replace(
        "import (", 'import (\n"github.com/musix/backhaul/internal/wildstatus"', 1
    )
    file.write_text(fn(value))


(root / "internal/wildstatus").mkdir(exist_ok=True)
shutil.copyfile(overlay / "status.go", root / "internal/wildstatus/status.go")
(root / "internal/wildauth").mkdir(exist_ok=True)
shutil.copyfile(overlay / "auth.go", root / "internal/wildauth/auth.go")
shutil.copyfile(overlay / "auth_test.go", root / "internal/wildauth/auth_test.go")
(root / "internal/wilddirect").mkdir(exist_ok=True)
for path in overlay.glob("direct_*.go"):
    shutil.copyfile(path, root / "internal/wilddirect" / path.name)
shutil.copyfile(overlay / "main.go", root / "main.go")
shutil.copyfile(overlay / "check.go", root / "cmd/check.go")
shutil.copyfile(overlay / "go.mod.lock", root / "go.mod")
shutil.copyfile(overlay / "go.sum.lock", root / "go.sum")
edit(
    "config/config.go",
    "type ServerConfig struct {",
    'type ServerConfig struct {\n WildPool int `toml:"wild_pool"`',
)
edit(
    "config/config.go",
    "type ClientConfig struct {",
    'type ClientConfig struct {\n WildCAFile string `toml:"wild_ca_file"`',
)
edit(
    "internal/utils/network/ws_dialer.go",
    '"crypto/tls"',
    '"github.com/musix/backhaul/internal/wildauth"',
)
edit(
    "internal/utils/network/ws_dialer.go",
    "tlsConfig := &tls.Config{\n\t\t\tInsecureSkipVerify: true, // Skip server certificate verification\n\t\t}",
    "tlsConfig := wildauth.TLSClientConfig()",
)
edit(
    "internal/utils/network/ws_dialer.go",
    "dialer.Dial(wsURL, headers)",
    "dialer.DialContext(ctx, wsURL, headers)",
)


def tcp(value):
    value = value.replace(
        "done := make(chan struct{})",
        "defer wildstatus.Stream()()\n done := make(chan struct{})",
        1,
    )
    value = value.replace(
        "transferData(from, to, logger, usage, remotePort, sniffer)",
        "transferData(from, to, logger, usage, remotePort, sniffer, true)",
    )
    value = value.replace(
        "transferData(to, from, logger, usage, remotePort, sniffer)",
        "transferData(to, from, logger, usage, remotePort, sniffer, false)",
    )
    value = value.replace(
        "remotePort int, sniffer bool) {\n\tbuf :=",
        "remotePort int, sniffer bool, first bool) {\n\tbuf :=",
    )
    return value.replace(
        "if sniffer {\n\t\t\tusage.AddOrUpdatePort",
        "wildstatus.TCPTransfer(first,totalWritten)\n if sniffer {\n\t\t\tusage.AddOrUpdatePort",
    )


def ws(value):
    value = value.replace(
        "done := make(chan struct{})",
        "defer wildstatus.Stream()()\n done := make(chan struct{})",
        1,
    )
    return value.replace(
        "if sniffer {\n\t\t\t\tusage.AddOrUpdatePort",
        "wildstatus.Transfer(false,w)\n if sniffer {\n\t\t\t\tusage.AddOrUpdatePort",
    ).replace(
        "if sniffer {\n\t\t\tusage.AddOrUpdatePort",
        "wildstatus.Transfer(true,n)\n if sniffer {\n\t\t\tusage.AddOrUpdatePort",
    )


instrument("internal/utils/handlers/tcp_handler.go", tcp)
instrument("internal/utils/handlers/ws_handler.go", ws)
for mode in ("tcp", "tcpmux", "ws", "wsmux"):

    def client_pool(value):
        # Keep the configured pool target fixed. The server can request a
        # replacement and the periodic loop repairs failed dials, but pending
        # dials plus healthy pool connections are bounded by that target.
        typ = re.search(r"func \(c \*(\w+)\) poolMaintainer\(\)", value).group(1)
        value = re.sub(
            r"(poolConnections\s+int32)", r"\1\n dialing int32", value, count=1
        )
        value = value.replace("go c.tunnelDialer()", "c.requestDial()")
        fixed = f"""func (c *{typ}) poolMaintainer() {{
 ticker := time.NewTicker(time.Second); defer ticker.Stop()
 for {{ for i:=0; i<c.config.ConnPoolSize; i++ {{ c.requestDial() }}
 select {{ case <-c.ctx.Done(): return; case <-ticker.C: }} }}
}}
func (c *{typ}) requestDial() {{
 for {{ pending:=atomic.LoadInt32(&c.dialing)
 if max(atomic.LoadInt32(&c.poolConnections),0)+pending>=int32(c.config.ConnPoolSize) {{ return }}
 if atomic.CompareAndSwapInt32(&c.dialing,pending,pending+1) {{ go c.tunnelDialer(); return }}
 }}
}}
"""
        value, count = re.subn(
            r"func \(c \*\w+\) poolMaintainer\(\) \{.*?(?=\nfunc \(c )",
            fixed,
            value,
            count=1,
            flags=re.S,
        )
        if count != 1:
            raise RuntimeError("missing pool maintainer")
        value = re.sub(
            r"(func \(c \*\w+\) tunnelDialer\(\) \{)",
            r"\1\n pending:=true; defer func(){if pending {atomic.AddInt32(&c.dialing,-1)}}()",
            value,
            count=1,
        )
        value = re.sub(
            r"atomic\.AddInt32\(&c\.poolConnections, ([+-]?\d+)\)",
            r"wildstatus.Pool(atomic.AddInt32(&c.poolConnections, \1))",
            value,
        )
        value = value.replace(
            "wildstatus.Pool(atomic.AddInt32(&c.poolConnections, 1))",
            "wildstatus.Pool(atomic.AddInt32(&c.poolConnections, 1)); pending=false; atomic.AddInt32(&c.dialing,-1)",
        )
        value = value.replace(
            'c.logger.Errorf("invalid token received. Expected: %s, Received: %s. Retrying...", c.config.Token, message)',
            'c.logger.Warn("invalid token received; retrying")',
        )
        return value.replace(
            "c.poolConnections = 0",
            "atomic.StoreInt32(&c.poolConnections, 0); wildstatus.Pool(0)",
        )

    instrument(f"internal/client/transport/{mode}.go", client_pool)

    def server_pool(value):
        value = value.replace(
            's.logger.Warnf("invalid security token received: %s", msg)',
            's.logger.Warn("invalid security token received")',
        )
        return re.sub(
            r"(case [^\n]*s\.tunnelChannel[^\n]*:\s*(?://[^\n]*)?)\n",
            r"\1\n wildstatus.Pool(int32(len(s.tunnelChannel)))\n",
            value,
        )

    instrument(f"internal/server/transport/{mode}.go", server_pool)

for role in ("client", "server"):

    def udp(value):
        name = "UDPDialer" if role == "client" else "UDPConnectionHandler"
        value = re.sub(
            r"(func " + name + r"\([^\n]*\) \{)",
            r"\1\n defer wildstatus.Stream()()",
            value,
            count=1,
        )
        return re.sub(
            r"(func (tcpToUDP|udpToTCP)\(.*?)(?=\nfunc |\Z)",
            lambda m: m.group(1).replace(
                "if sniffer {",
                "wildstatus.Transfer("
                + (
                    "true," + ("r" if role == "client" else "packetSize")
                    if m.group(2) == "udpToTCP"
                    else "false,totalWritten"
                )
                + ")\n if sniffer {",
            ),
            value,
            flags=re.S,
        )

    instrument(f"internal/{role}/transport/accept_udp.go", udp)

# Raw TCP pool sockets previously relied on the source IP of the control
# connection. Authenticate each connection, with fresh nonces, and replace
# the old cleartext control token exchange by a version marker.
for mode in ("tcp", "tcpmux"):
    path = root / f"internal/client/transport/{mode}.go"
    value = path.read_text().replace(
        "import (", 'import (\n"github.com/musix/backhaul/internal/wildauth"', 1
    )
    control = "tunnelTCPConn" if mode == "tcp" else "tunnelConn"
    data = "tcpConn" if mode == "tcp" else "tunnelConn"
    value = value.replace(
        "// Sending security token",
        f"if err:=wildauth.Client({control},c.config.Token); err!=nil {{ {control}.Close(); time.Sleep(c.config.RetryInterval); continue }}\n // Authenticated control marker",
    )
    value = value.replace(
        f"SendBinaryTransportString({control}, c.config.Token, utils.SG_Chan)",
        f"SendBinaryTransportString({control}, wildauth.Marker, utils.SG_Chan)",
    )
    value = value.replace("message == c.config.Token", "message == wildauth.Marker")
    value = value.replace(
        "// Increment active connections counter",
        f"if err:=wildauth.Client({data},c.config.Token); err!=nil {{ {data}.Close(); return }}\n // Increment active connections counter",
    )
    path.write_text(value)
    path = root / f"internal/server/transport/{mode}.go"
    value = path.read_text().replace(
        "import (", 'import (\n"github.com/musix/backhaul/internal/wildauth"', 1
    )
    value = value.replace(
        "// Drop all suspicious packets",
        "if err:=wildauth.Server(tcpConn,s.config.Token); err!=nil { tcpConn.Close(); continue }\n // Drop all suspicious packets",
    )
    value = value.replace("msg != s.config.Token", "msg != wildauth.Marker")
    value = value.replace(
        "SendBinaryTransportString(conn, s.config.Token, utils.SG_Chan)",
        "SendBinaryTransportString(conn, wildauth.Marker, utils.SG_Chan)",
    )
    path.write_text(value)

for mode in ("ws", "wsmux"):
    path = root / f"internal/server/transport/{mode}.go"
    value = path.read_text().replace(
        "import (", 'import (\n"github.com/musix/backhaul/internal/wildauth"', 1
    )
    value = value.replace(
        'authHeader != fmt.Sprintf("Bearer %v", s.config.Token)',
        "!wildauth.BearerOK(authHeader,s.config.Token)",
    )
    value = value.replace(
        "IdleTimeout: -1,",
        "IdleTimeout: 30*time.Second, ReadHeaderTimeout: 5*time.Second, MaxHeaderBytes: 16<<10,",
    )
    value = value.replace(
        "CheckOrigin: func(r *http.Request) bool {\n\t\t\treturn true",
        'CheckOrigin: func(r *http.Request) bool {\n return r.Header.Get("Origin")==""',
    )
    value = value.replace(
        "conn, err := upgrader.Upgrade(w, r, nil)",
        'if r.URL.Path != "/channel" && !strings.HasPrefix(r.URL.Path, "/tunnel/") { http.NotFound(w,r); return }\n conn, err := upgrader.Upgrade(w, r, nil)',
    )
    path.write_text(value)
