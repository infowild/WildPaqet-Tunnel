#!/usr/bin/env bash
# Run in a private mount namespace so the service installer sees a fresh host.
set -euo pipefail
umask 077
if [[ $EUID -ne 0 || $# -lt 1 || $# -gt 2 ]]; then exit 2; fi
if [[ $(readlink /proc/self/ns/mnt) == "$(readlink /proc/1/ns/mnt)" ]]; then
    echo 'Run this test in a private mount namespace.' >&2
    exit 2
fi

archive=$(realpath "$1")
baseline=''
if (( $# == 2 )); then baseline=$(realpath "$2"); fi
lab=$(mktemp -d /tmp/wild-fresh-agent.XXXXXX)
mounts=()
cleanup() {
    for (( index=${#mounts[@]}-1; index>=0; index-- )); do
        umount --lazy "${mounts[$index]}"
    done
    rm -rf -- "$lab"
}
trap cleanup EXIT
for target in /etc /usr/local /var/lib; do
    layer="$lab/${target//\//_}"
    mkdir -p "$layer/upper" "$layer/work"
    chmod --reference="$target" "$layer/upper"
    mount -t overlay overlay -o "lowerdir=$target,upperdir=$layer/upper,workdir=$layer/work" "$target"
    mounts+=("$target")
done
test ! -e /etc/wildcontrol

mkdir "$lab/bundle" "$lab/mock-bin" "$lab/profile"
tar -xzf "$archive" -C "$lab/bundle"
candidate="$lab/bundle/wildpaqet-v4"
bootstrap="$candidate"
if [[ -n $baseline ]]; then
    mkdir "$lab/baseline"
    tar -xzf "$baseline" -C "$lab/baseline"
    bootstrap="$lab/baseline/wildpaqet-v4"
fi

# The real installer creates the service account and validates the config as
# that account. Intercept systemctl so the host's systemd is never changed.
cat > "$lab/mock-bin/systemctl" <<'SCRIPT'
#!/usr/bin/env bash
case "$*" in
    daemon-reload) ;;
    'enable --now wildcontrol-agent') touch "$WILD_INSTALL_LAB/agent-enabled" ;;
    'stop wildcontrol-agent') rm -f -- "$WILD_INSTALL_LAB/agent-enabled" ;;
    'start wildcontrol-agent')
        if [[ -f $WILD_INSTALL_LAB/fail-first-start ]]; then
            rm -- "$WILD_INSTALL_LAB/fail-first-start"
            exit 1
        fi
        touch "$WILD_INSTALL_LAB/agent-enabled"
        ;;
    'is-active --quiet wildcontrol-agent') test -f "$WILD_INSTALL_LAB/agent-enabled" ;;
    'is-active --quiet wildcontrol-controller'|'is-active --quiet wildcontrol-probe') exit 3 ;;
    *) exit 2 ;;
esac
SCRIPT
chmod 0755 "$lab/mock-bin/systemctl"
export PATH="$lab/mock-bin:$PATH" WILD_INSTALL_LAB="$lab"
# Fail before installing anything if the runner mounted the shim with noexec.
"$lab/mock-bin/systemctl" daemon-reload

profile="$lab/profile"
printf '%s\n' '{"id":"entry","cluster":"install-lab","roles":["agent"]}' > "$profile/profile.json"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=IP:127.0.0.1' -keyout "$profile/engine.key" -out "$profile/engine.crt" >/dev/null 2>&1
cp "$profile/engine.crt" "$profile/fleet-ca.crt"
token=$(openssl rand -hex 32)
cat > "$profile/agent.json" <<JSON
{"id":"entry","token":"$token","controller":"https://127.0.0.1:28460","managed_root":"/var/lib/wildcontrol-agent/instances","engine_binaries":{"wildpaqet":"/usr/local/libexec/wildpaqet/wildpaqet","wildguard":"/usr/local/libexec/wildpaqet/wildguard","wildspeed":"/usr/local/libexec/wildpaqet/wildspeed","wildback":"/usr/local/libexec/wildpaqet/wildback"},"instances":[]}
JSON

bash "$bootstrap/scripts/setup-v4.sh" apply "$profile"
test "$(stat -c '%a' /etc/wildcontrol)" = 755
test "$(stat -c '%a %U %G' /etc/wildcontrol/agent.json)" = '640 root wildcontrol-agent'
runuser -u wildcontrol-agent -- test -r /etc/wildcontrol/agent.json
echo 'PASS fresh Agent configuration has the intended permissions'

# Simulate retrying the same profile after RC13 left a private parent directory.
rm "$lab/agent-enabled"
chmod 0700 /etc/wildcontrol
bash "$bootstrap/scripts/setup-v4.sh" apply "$profile"
test "$(stat -c '%a' /etc/wildcontrol)" = 755
test "$(stat -c '%a %U %G' /etc/wildcontrol/agent.json)" = '640 root wildcontrol-agent'
runuser -u wildcontrol-agent -- test -r /etc/wildcontrol/agent.json
echo 'PASS retry repairs the permissions left by RC13'

if [[ -n $baseline ]]; then
    managed=/var/lib/wildcontrol-agent/instances
    install -d -m 0750 -o wildcontrol-agent -g wildcontrol-agent "$managed/pair-one"
    printf '%s\n' '{"public-8443":{"id":"public-8443","listen":"0.0.0.0:8443","node":"entry","protocol":"both","candidates":[{"instance":"pair-one","address":"127.0.0.1:20000"}],"policy":"balanced","optimize":true,"interval_seconds":60}}' > "$managed/routes.json"
    printf '%s\n' '{"spec":{"engine":"wildpaqet","config":"role: client\n","probe":{"url":"https://127.0.0.1:20001","token":"0123456789abcdef0123456789abcdef","candidate_id":"pair-one","source":"entry","destination":"exit"}},"running":true}' > "$managed/pair-one/manifest.json"
    chown wildcontrol-agent:wildcontrol-agent "$managed/routes.json" "$managed/pair-one/manifest.json"
    sha256sum /etc/wildcontrol/agent.json /etc/wildcontrol/fleet-trust.pem /etc/wildcontrol/engine.crt \
        /etc/systemd/system/wildcontrol-agent.service "$managed/routes.json" "$managed/pair-one/manifest.json" > "$lab/preserved"
    installed=/usr/local/libexec/wildpaqet
    cmp "$bootstrap/bin/wildcontrol" "$installed/wildcontrol"
    touch "$lab/fail-first-start"
    if bash "$candidate/scripts/setup-v4.sh" upgrade-local > "$lab/rollback.log" 2>&1; then
        echo 'An unsuccessful activation passed the upgrade check' >&2
        exit 1
    fi
    grep -Fq 'previous binaries restored' "$lab/rollback.log" || { cat "$lab/rollback.log" >&2; exit 1; }
    (cd "$installed" && sha256sum --check "$bootstrap/bin/SHA256SUMS")
    systemctl is-active --quiet wildcontrol-agent
    sha256sum --check "$lab/preserved"

    bash "$candidate/scripts/setup-v4.sh" upgrade-local
    (cd "$installed" && sha256sum --check "$candidate/bin/SHA256SUMS")
    systemctl is-active --quiet wildcontrol-agent
    sha256sum --check "$lab/preserved"
    runuser -u wildcontrol-agent -- test -r /etc/wildcontrol/agent.json
    echo 'PASS packaged upgrade and rollback preserve the existing Agent configuration and route state'
fi
