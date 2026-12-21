#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run from an extracted release on the operator workstation. Current releases
# contain the security-rebuilt Rust engines and their corresponding source.
if [[ $# -ne 1 || $1 != *.tar.gz ]]; then
    echo 'Usage: complete-v4-bundle.sh NEW_LOCAL_ARCHIVE.tar.gz' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
archive=$(realpath -m -- "$1")
cache=$(realpath -m -- "${WILDPAQET_DOWNLOAD_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/wildpaqet/engines}")
if [[ -e $archive || -e $archive.sha256 || ! -d $(dirname -- "$archive") ]]; then
    echo 'Choose a new archive in an existing directory' >&2
    exit 2
fi
case $(cat "$root/bin/PLATFORM.txt") in
    linux/amd64) asset=x86_64 ;;
    linux/arm64) asset=aarch64 ;;
    *) echo 'Unsupported release architecture' >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bundle="$work/wildpaqet-v4"
mkdir "$bundle"
cp -a -- "$root/bin" "$root/scripts" "$root/docs" "$root/deploy" "$root/LICENSE-WildPaqet" "$bundle/"
cd "$bundle/bin"
for binary in wildcontrol wildpaqet wildguard wildspeed wildback; do
    if [[ $(grep -Ec "^[0-9a-f]{64}  $binary$" SHA256SUMS) -ne 1 ]]; then
        echo "Missing or duplicate SHA-256 for $binary" >&2
        exit 2
    fi
done
if [[ $(wc -l < SHA256SUMS) -ne 5 ]]; then
    echo 'Unexpected engine checksum entries' >&2
    exit 2
fi
grep -E '^[0-9a-f]{64}  (wildcontrol|wildpaqet|wildback)$' SHA256SUMS | sha256sum --check --strict
fetch_engine() {
    local binary=$1 url=$2 expected file status=0
    expected=$(awk -v name="$binary" '$2 == name {print $1}' SHA256SUMS)
    file="$cache/$binary-$asset-$expected"
    if [[ -f $file ]] && [[ $(sha256sum "$file" | cut -d' ' -f1) == "$expected" ]]; then
        echo "Using verified cached $binary"
    else
        rm -f -- "$file"
        if [[ -f $file.part ]] && [[ $(sha256sum "$file.part" | cut -d' ' -f1) == "$expected" ]]; then
            mv -- "$file.part" "$file"
        else
            local options=(--fail --location --show-error --progress-bar --connect-timeout 15 --speed-limit 512 --speed-time 45 --max-time 1200)
            if [[ ${WILDPAQET_IPV4_ONLY:-0} == 1 ]]; then options+=(-4); fi
            echo "Downloading $binary..."
            if [[ -s $file.part ]]; then
                echo "Resuming $binary..."
                curl "${options[@]}" --continue-at - -o "$file.part" "$url" || status=$?
                if [[ $status == 33 || $status == 36 ]]; then
                    rm -f -- "$file.part"
                    status=0
                    curl "${options[@]}" -o "$file.part" "$url" || status=$?
                fi
            else
                curl "${options[@]}" -o "$file.part" "$url" || status=$?
            fi
            if (( status != 0 )); then
                echo "Download failed for $binary (curl $status). Retry to resume, or prepare a bundle on a connected host." >&2
                return "$status"
            fi
            if [[ $(sha256sum "$file.part" | cut -d' ' -f1) != "$expected" ]]; then
                rm -f -- "$file.part"
                echo "Checksum mismatch for $binary" >&2
                return 1
            fi
            mv -- "$file.part" "$file"
        fi
    fi
    cp -- "$file" "$binary"
}
if [[ -f wildguard && -f wildspeed ]]; then
    echo 'Using the supplied Rust engines.'
elif [[ -d rust-engine-source ]]; then
    echo 'Security-rebuilt Rust engines are missing from the package.' >&2
    exit 2
else
    # Legacy releases published the unmodified engines separately.
    install -d -m 0700 "$cache"
    fetch_engine wildguard "https://github.com/SamNet-dev/hopguard/releases/download/v1/hopguard-${asset}-unknown-linux-musl"
    fetch_engine wildspeed "https://github.com/CluvexStudio/rakhsh/releases/download/v0.2.0/rakhsh-${asset}-unknown-linux-musl"
fi
sha256sum --check --strict SHA256SUMS
chmod 0755 wildguard wildspeed
tar --owner=0 --group=0 --numeric-owner -czf "$work/package.tar.gz" -C "$work" wildpaqet-v4
set -o noclobber
cat "$work/package.tar.gz" > "$archive"
(
    cd -- "$(dirname -- "$archive")"
    sha256sum -- "$(basename -- "$archive")" > "$(basename -- "$archive").sha256"
)
echo "Created complete local deployment archive: $archive"
