#!/usr/bin/env bash
set -euo pipefail
umask 077

# Public bootstrap for a panel-first installation. The coordinator runs on
# the operator's Linux workstation or one of the servers with SSH access.
if [[ $# -gt 1 || ${1:-} == --help ]]; then
    echo 'Usage: easy-install-v4.sh [PRIVATE_FLEET_DIRECTORY]'
    exit 0
fi
tag=core-v4.0.0-rc.3
base="https://github.com/infowild/WildPaqet-Tunnel/releases/download/$tag"
plan=$(realpath -m -- "${1:-./wildpaqet-fleet}")
missing=false
for tool in python3 openssl ssh scp ssh-keygen ssh-copy-id curl tar gzip sha256sum; do
    if ! command -v "$tool" >/dev/null; then missing=true; fi
done
if "$missing"; then
    command -v apt-get >/dev/null || { echo 'The installer requires Debian or Ubuntu apt repositories.' >&2; exit 2; }
    elevation=()
    if [[ $EUID -ne 0 ]]; then elevation=(sudo); fi
    "${elevation[@]}" apt-get update
    "${elevation[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 openssl openssh-client curl ca-certificates tar gzip coreutils
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
download() {
    local arch=$1 name="wildpaqet-v4-linux-$1.tar.gz" directory="$work/$1"
    if [[ -d $directory/wildpaqet-v4 ]]; then return; fi
    mkdir -p "$directory"
    curl --fail --silent --show-error --location --retry 2 --max-time 180 -o "$directory/$name" "$base/$name"
    curl --fail --silent --show-error --location --retry 2 --max-time 60 -o "$directory/$name.sha256" "$base/$name.sha256"
    (cd "$directory" && sha256sum --check --strict "$name.sha256" && tar -xzf "$name")
}

case $(uname -m) in
    aarch64) bootstrap_arch=arm64 ;;
    *) bootstrap_arch=amd64 ;;
esac
download "$bootstrap_arch"
coordinator="$work/$bootstrap_arch/wildpaqet-v4/scripts/setup-v4.sh"
if [[ ! -r /dev/tty ]]; then
    echo 'Run this installer in an interactive terminal.' >&2
    exit 2
fi
bash "$coordinator" easy-plan "$plan" </dev/tty
architectures=$(bash "$coordinator" architectures "$plan")
archives=()
while IFS= read -r platform; do
    case $platform in
        linux/amd64) arch=amd64 ;;
        linux/arm64) arch=arm64 ;;
        *) echo 'Unsupported architecture detected' >&2; exit 2 ;;
    esac
    download "$arch"
    archive="$work/local-$arch.tar.gz"
    bash "$work/$arch/wildpaqet-v4/scripts/complete-v4-bundle.sh" "$archive"
    archives+=("$archive")
done <<< "$architectures"
(( ${#archives[@]} > 0 ))
args=(deploy "$plan" "${archives[0]}" --dependencies)
for archive in "${archives[@]:1}"; do args+=(--extra-archive "$archive"); done
bash "$coordinator" "${args[@]}"
echo "Open the Controller URL above and copy only admin_token from $plan/fleet.json."
echo "If you chose a private certificate instead of a public DNS domain, import the fleet CA at $plan/ca/ca.crt."
echo 'Create and test your first tunnel in the web panel, then publish its service route.'
if [[ -t 1 ]]; then
    python3 - "$plan/fleet.json" > /dev/tty <<'PY'
import json, sys
print("\nAdmin login token (keep private): " + json.load(open(sys.argv[1]))["admin_token"])
PY
fi
