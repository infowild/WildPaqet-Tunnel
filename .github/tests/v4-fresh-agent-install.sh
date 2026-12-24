#!/usr/bin/env bash
# Run in a private mount namespace so the service installer sees a fresh host.
set -euo pipefail
umask 077
if [[ $EUID -ne 0 || $# -ne 1 ]]; then exit 2; fi
if [[ $(readlink /proc/self/ns/mnt) == "$(readlink /proc/1/ns/mnt)" ]]; then
    echo 'Run this test in a private mount namespace.' >&2
    exit 2
fi

archive=$(realpath "$1")
lab=$(mktemp -d /tmp/wild-fresh-agent.XXXXXX)
mounts=()
cleanup() {
    for (( index=${#mounts[@]}-1; index>=0; index-- )); do
        umount --lazy "${mounts[$index]}"
    done
    rm -rf -- "$lab"
}
trap cleanup EXIT
for target in /etc /usr/local; do
    layer="$lab/${target//\//_}"
    mkdir -p "$layer/upper" "$layer/work"
    chmod --reference="$target" "$layer/upper"
    mount -t overlay overlay -o "lowerdir=$target,upperdir=$layer/upper,workdir=$layer/work" "$target"
    mounts+=("$target")
done
test ! -e /etc/wildcontrol

mkdir "$lab/bundle" "$lab/mock-bin" "$lab/profile"
tar -xzf "$archive" -C "$lab/bundle"

# The real installer creates the service account and validates the config as
# that account. Intercept systemctl so the host's systemd is never changed.
cat > "$lab/mock-bin/systemctl" <<'SCRIPT'
#!/usr/bin/env bash
case "$*" in
    daemon-reload) ;;
    'enable --now wildcontrol-agent') touch "$WILD_INSTALL_LAB/agent-enabled" ;;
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

bash "$lab/bundle/wildpaqet-v4/scripts/setup-v4.sh" apply "$profile"
test "$(stat -c '%a' /etc/wildcontrol)" = 755
test "$(stat -c '%a %U %G' /etc/wildcontrol/agent.json)" = '640 root wildcontrol-agent'
runuser -u wildcontrol-agent -- test -r /etc/wildcontrol/agent.json
echo 'PASS fresh Agent configuration has the intended permissions'

# Simulate retrying the same profile after RC13 left a private parent directory.
rm "$lab/agent-enabled"
chmod 0700 /etc/wildcontrol
bash "$lab/bundle/wildpaqet-v4/scripts/setup-v4.sh" apply "$profile"
test "$(stat -c '%a' /etc/wildcontrol)" = 755
test "$(stat -c '%a %U %G' /etc/wildcontrol/agent.json)" = '640 root wildcontrol-agent'
runuser -u wildcontrol-agent -- test -r /etc/wildcontrol/agent.json
echo 'PASS retry repairs the permissions left by RC13'
