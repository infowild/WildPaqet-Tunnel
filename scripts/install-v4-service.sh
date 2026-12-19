#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -ne 2 || $EUID -ne 0 ]]; then
    echo 'Usage (root): install-v4-service.sh controller|agent|probe STAGED_BINARIES_DIRECTORY' >&2
    echo '              install-v4-service.sh --prepare controller|agent|probe' >&2
    exit 2
fi
prepare=false
if [[ $1 == --prepare ]]; then
    prepare=true
    role=$2
else
    role=$1
    stage=$2
fi
case $role in
    controller|agent|probe) ;;
    *) echo 'Unknown service role' >&2; exit 2 ;;
esac

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
name="wildcontrol-$role"
prepare_account() {
    if ! getent passwd "$name" >/dev/null; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$name"
    fi
}
if $prepare; then
    prepare_account
    if [[ ! -d /etc/wildcontrol ]]; then
        install -d -m 0755 /etc/wildcontrol
    fi
    echo "Prepared service account $name. Install its private configuration and TLS files before the service."
    exit 0
fi
config="/etc/wildcontrol/$role.json"
if [[ $role == probe ]]; then config=/etc/wildcontrol/probe-server.json; fi
destination=/usr/local/libexec/wildpaqet
if [[ ! -f $config || -L $config || $(stat -c '%u' -- "$config") -ne 0 ]]; then
    echo "Create a root-owned regular file $config before installation" >&2
    exit 2
fi
if [[ ! -d $stage ]]; then
    echo 'Staged binary directory is unavailable' >&2
    exit 2
fi
if [[ -e $destination && ( ! -d $destination || -L $destination || $(stat -c '%u' -- "$destination") -ne 0 ) ]]; then
    echo 'Engine installation directory must be a root-owned regular directory' >&2
    exit 2
fi
install -d -m 0755 "$destination"
exec 9>"$destination/.install.lock"
flock -x 9
private_stage=$(mktemp -d "$destination/.install-XXXXXX")
trap 'rm -f -- "$private_stage/wildcontrol" "$private_stage/wildpaqet" "$private_stage/wildguard" "$private_stage/wildspeed" "$private_stage/wildback" "$private_stage/SHA256SUMS" "$private_stage/SOURCES.txt"; rmdir -- "$private_stage"' EXIT
for binary in wildcontrol wildpaqet wildguard wildspeed wildback; do
    if [[ ! -f $stage/$binary || -L $stage/$binary ]]; then
        echo "Missing staged engine: $binary" >&2
        exit 2
    fi
    cp --no-dereference -- "$stage/$binary" "$private_stage/$binary"
done
if [[ ! -f $stage/SHA256SUMS || -L $stage/SHA256SUMS ]]; then
    echo 'Missing SHA256SUMS; stage and verify the binaries first' >&2
    exit 2
fi
cp --no-dereference -- "$stage/SHA256SUMS" "$private_stage/SHA256SUMS"
if [[ -f $stage/SOURCES.txt && ! -L $stage/SOURCES.txt ]]; then
    cp --no-dereference -- "$stage/SOURCES.txt" "$private_stage/SOURCES.txt"
fi
(
    cd -- "$private_stage"
    if [[ ! -f SHA256SUMS || -L SHA256SUMS ]]; then exit 2; fi
    for binary in wildcontrol wildpaqet wildguard wildspeed wildback; do
        if [[ ! -f $binary || -L $binary ]]; then exit 2; fi
        if [[ $(grep -Ec "^[0-9a-f]{64}  $binary$" SHA256SUMS) -ne 1 ]]; then
            echo "Invalid or missing checksum for $binary" >&2
            exit 2
        fi
    done
    grep -E '^[0-9a-f]{64}  (wildcontrol|wildpaqet|wildguard|wildspeed|wildback)$' SHA256SUMS | sha256sum --check --strict
)
prepare_account
chown root:"$name" "$config"
chmod 0640 "$config"
if ! runuser -u "$name" -- test -r "$config"; then
    echo "Service user $name cannot read $config; check parent directory permissions" >&2
    exit 2
fi
chmod 0711 "$private_stage"
chmod 0755 "$private_stage/wildcontrol"
if ! runuser -u "$name" -- "$private_stage/wildcontrol" validate-config -role "$role" -config "$config"; then
    echo "Service configuration failed validation for $name" >&2
    exit 2
fi
for binary in wildcontrol wildpaqet wildguard wildspeed wildback; do
    install -m 0755 "$private_stage/$binary" "$destination/$binary.new"
    mv -f -- "$destination/$binary.new" "$destination/$binary"
done
if [[ -f $private_stage/SOURCES.txt && ! -L $private_stage/SOURCES.txt ]]; then
    install -m 0644 "$private_stage/SOURCES.txt" "$destination/SOURCES.txt"
fi
install -m 0644 "$root/deploy/systemd/$name.service" "/etc/systemd/system/$name.service"
systemctl daemon-reload
echo "Installed $name. Verify certificate/config permissions, then run: systemctl enable --now $name"
