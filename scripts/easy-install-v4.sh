#!/usr/bin/env bash
set -euo pipefail
umask 077

tag=core-v4.0.0-rc.6
base="https://github.com/infowild/WildPaqet-Tunnel/releases/download/$tag"
usage() {
    cat <<'EOF'
Usage: easy-install-v4.sh [PRIVATE_FLEET_DIRECTORY]
       easy-install-v4.sh --add-server [PRIVATE_FLEET_DIRECTORY]
       easy-install-v4.sh --add-server --offline-dir DIRECTORY [PRIVATE_FLEET_DIRECTORY]
       easy-install-v4.sh --upgrade [PRIVATE_FLEET_DIRECTORY]
       easy-install-v4.sh --offline-dir DIRECTORY [PRIVATE_FLEET_DIRECTORY]
       easy-install-v4.sh --prepare-offline DIRECTORY [amd64|arm64|both]
EOF
}
mode=online
add_server=false
upgrade=false
offline=''
selection=amd64
if [[ ${1:-} == --add-server ]]; then add_server=true; shift; fi
if [[ ${1:-} == --upgrade ]]; then upgrade=true; shift; fi
case ${1:-} in
    --help|-h) usage; exit 0 ;;
    --offline-dir)
        [[ $# -ge 2 && $# -le 3 ]] || { usage; exit 2; }
        mode=offline; offline=$(realpath -m -- "$2"); shift 2 ;;
    --prepare-offline)
        [[ $# -ge 2 && $# -le 3 ]] || { usage; exit 2; }
        mode=prepare; offline=$(realpath -m -- "$2"); selection=${3:-amd64}
        case $selection in amd64|arm64|both) ;; *) usage; exit 2 ;; esac
        shift "$#" ;;
esac
[[ $# -le 1 ]] || { usage; exit 2; }
plan=$(realpath -m -- "${1:-./wildpaqet-fleet}")
cache=$(realpath -m -- "${WILDPAQET_DOWNLOAD_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/wildpaqet/$tag}")

echo "WildPaqet V4 installer ($tag)"
echo 'Checking required tools...'
missing=false
tools=(tar gzip sha256sum)
if [[ $mode != offline ]]; then tools+=(curl); fi
if [[ $mode != prepare ]]; then tools+=(python3 openssl ssh scp ssh-keygen ssh-copy-id); fi
for tool in "${tools[@]}"; do
    if ! command -v "$tool" >/dev/null; then missing=true; fi
done
if "$missing"; then
    command -v apt-get >/dev/null || { echo 'The installer requires Debian or Ubuntu apt repositories.' >&2; exit 2; }
    elevation=()
    if [[ $EUID -ne 0 ]]; then elevation=(sudo); fi
    apt_options=(-o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)
    "${elevation[@]}" apt-get update "${apt_options[@]}"
    "${elevation[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install "${apt_options[@]}" -y --no-install-recommends \
        python3 openssl openssh-client curl ca-certificates tar gzip coreutils
fi

install -d -m 0700 "$cache"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
verify() {
    local file=$1 actual expected
    [[ -f $file && -f $file.sha256 ]] || return 1
    expected=$(cut -d' ' -f1 "$file.sha256")
    [[ $expected =~ ^[0-9a-f]{64}$ ]] || return 1
    actual=$(sha256sum "$file" | cut -d' ' -f1)
    [[ $actual == "$expected" ]]
}
curl_asset() {
    local url=$1 output=$2 status=0
    local options=(--fail --location --show-error --progress-bar --connect-timeout 15 --speed-limit 512 --speed-time 45 --max-time 1200)
    if [[ ${WILDPAQET_IPV4_ONLY:-0} == 1 ]]; then options+=(-4); fi
    if [[ -s $output.part ]]; then
        echo "Resuming $(basename -- "$output")..."
        curl "${options[@]}" --continue-at - -o "$output.part" "$url" || status=$?
        if [[ $status == 33 || $status == 36 ]]; then
            echo 'The endpoint declined resumption; restarting this file.'
            rm -f -- "$output.part"
            status=0
            curl "${options[@]}" -o "$output.part" "$url" || status=$?
        fi
    else
        curl "${options[@]}" -o "$output.part" "$url" || status=$?
    fi
    if (( status != 0 )); then
        echo "Download failed for $(basename -- "$output") (curl $status). Run the installer again to resume, or prepare an offline bundle on a connected server." >&2
        return "$status"
    fi
    mv -f -- "$output.part" "$output"
}
download_verified() {
    local name=$1 file="$cache/$1"
    if verify "$file"; then echo "Using verified cached $name"; return; fi
    rm -f -- "$file" "$file.sha256"
    rm -f -- "$file.sha256.part"
    echo "Downloading $name checksum..."
    curl_asset "$base/$name.sha256" "$file.sha256"
    echo "Downloading $name..."
    if [[ -f $file.part ]] && [[ $(sha256sum "$file.part" | cut -d" " -f1) == $(cut -d" " -f1 "$file.sha256") ]]; then
        mv -f -- "$file.part" "$file"
    else
        curl_asset "$base/$name" "$file"
    fi
    if ! verify "$file"; then
        rm -f -- "$file" "$file.sha256"
        echo "Checksum mismatch for $name; retry to download a clean file." >&2
        exit 1
    fi
    echo "Verified $name"
}
complete_archive() {
    local arch=$1 name="wildpaqet-v4-linux-$1.tar.gz" full="$cache/wildpaqet-v4-local-linux-$1.tar.gz" dir="$work/$1"
    if verify "$full"; then echo "Using verified complete $arch bundle"; return; fi
    rm -f -- "$full" "$full.sha256"
    download_verified "$name"
    mkdir -p "$dir"
    tar -xzf "$cache/$name" -C "$dir"
    echo "Completing the $arch bundle with the two official upstream engines..."
    WILDPAQET_DOWNLOAD_CACHE="$cache/engines" bash "$dir/wildpaqet-v4/scripts/complete-v4-bundle.sh" "$full"
    verify "$full" || { echo 'Complete bundle verification failed' >&2; exit 1; }
}

if [[ $mode == prepare ]]; then
    install -d -m 0700 "$offline"
    arches=("$selection")
    if [[ $selection == both ]]; then arches=(amd64 arm64); fi
    for arch in "${arches[@]}"; do
        complete_archive "$arch"
        full="$cache/wildpaqet-v4-local-linux-$arch.tar.gz"
        for input in "$full" "$full.sha256"; do
            output="$offline/$(basename -- "$input")"
            if [[ -e $output ]]; then
                cmp -s "$input" "$output" || { echo "Different file exists: $output" >&2; exit 2; }
            else
                install -m 0600 "$input" "$output"
            fi
        done
    done
    download_verified easy-install-v4.sh
    for name in easy-install-v4.sh easy-install-v4.sh.sha256; do
        if [[ -e $offline/$name ]]; then
            cmp -s "$cache/$name" "$offline/$name" || { echo "Different file exists: $offline/$name" >&2; exit 2; }
        else
            install -m 0644 "$cache/$name" "$offline/$name"
        fi
    done
    echo "Offline installation files are ready in $offline. Copy the directory to the management server, then run:"
    echo "bash easy-install-v4.sh --offline-dir ."
    exit 0
fi

mkdir -p "$work/coordinator"
if [[ $mode == offline ]]; then
    echo "Checking offline bundles in $offline..."
    coordinator_archive=''
    for arch in amd64 arm64; do
        file="$offline/wildpaqet-v4-local-linux-$arch.tar.gz"
        if verify "$file"; then coordinator_archive=$file; break; fi
    done
    [[ -n $coordinator_archive ]] || { echo 'No verified complete offline bundle found.' >&2; exit 2; }
    tar -xzf "$coordinator_archive" -C "$work/coordinator"
    coordinator="$work/coordinator/wildpaqet-v4/scripts/setup-v4.sh"
else
    # Ask for server details before fetching any native engine binaries.
    download_verified wildpaqet-v4-setup.tar.gz
    tar -xzf "$cache/wildpaqet-v4-setup.tar.gz" -C "$work/coordinator"
    coordinator="$work/coordinator/scripts/setup-v4.sh"
fi
if [[ ! -r /dev/tty ]]; then echo 'Run this installer in an interactive terminal.' >&2; exit 2; fi
if "$add_server"; then
    bash "$coordinator" enrollment-prepare "$plan" "$work/join.json" </dev/tty
    arch=$(python3 - "$work/join.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["architecture"].split("/")[1])
PY
)
    case $arch in amd64|arm64) ;; *) echo 'Unsupported architecture' >&2; exit 2 ;; esac
    if [[ $mode == offline ]]; then
        archive="$offline/wildpaqet-v4-local-linux-$arch.tar.gz"
        verify "$archive" || { echo "Missing verified offline bundle for $arch" >&2; exit 2; }
    else
        complete_archive "$arch"
        archive="$cache/wildpaqet-v4-local-linux-$arch.tar.gz"
    fi
    bash "$coordinator" enrollment-deploy "$plan" "$work/join.json" "$archive"
    exit 0
fi
echo 'Preparing the private fleet and SSH access...'
if "$upgrade"; then
    [[ -f $plan/fleet.json ]] || { echo 'Original private fleet plan is required.' >&2; exit 2; }
else
    bash "$coordinator" easy-plan "$plan" </dev/tty
fi
echo 'Detecting server architectures...'
architectures=$(bash "$coordinator" architectures "$plan")
archives=()
while IFS= read -r platform; do
    case $platform in
        linux/amd64) arch=amd64 ;;
        linux/arm64) arch=arm64 ;;
        *) echo 'Unsupported architecture detected' >&2; exit 2 ;;
    esac
    if [[ $mode == offline ]]; then
        archive="$offline/wildpaqet-v4-local-linux-$arch.tar.gz"
        verify "$archive" || { echo "Missing verified offline bundle for $arch" >&2; exit 2; }
    else
        complete_archive "$arch"
        archive="$cache/wildpaqet-v4-local-linux-$arch.tar.gz"
    fi
    archives+=("$archive")
done <<< "$architectures"
(( ${#archives[@]} > 0 ))
if "$upgrade"; then args=(upgrade "$plan" "${archives[0]}"); else args=(deploy "$plan" "${archives[0]}" --dependencies); fi
for archive in "${archives[@]:1}"; do args+=(--extra-archive "$archive"); done
echo 'Installing services on the selected servers over SSH...'
bash "$coordinator" "${args[@]}"
if "$upgrade"; then exit 0; fi
echo "Open the Controller URL above and copy only admin_token from $plan/fleet.json."
echo "If you chose a private certificate instead of a public DNS domain, import the fleet CA at $plan/ca/ca.crt."
echo 'Create and test your first tunnel in the web panel, then publish its service route.'
echo 'Add additional servers from the Servers page using a temporary enrollment code.'
if [[ -t 1 ]]; then
    python3 - "$plan/fleet.json" > /dev/tty <<'PY'
import json, sys
print("\nAdmin login token (keep private): " + json.load(open(sys.argv[1]))["admin_token"])
PY
fi
