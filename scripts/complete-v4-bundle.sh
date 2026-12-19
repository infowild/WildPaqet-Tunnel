#!/usr/bin/env bash
set -euo pipefail
umask 077

# Run from an extracted public release on the operator workstation. Retrieve
# the two unmodified third-party engines directly from their own releases.
if [[ $# -ne 1 || $1 != *.tar.gz ]]; then
    echo 'Usage: complete-v4-bundle.sh NEW_LOCAL_ARCHIVE.tar.gz' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
archive=$(realpath -m -- "$1")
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
curl --fail --location --silent --show-error --max-time 180 \
    -o wildguard "https://github.com/SamNet-dev/hopguard/releases/download/v1/hopguard-${asset}-unknown-linux-musl"
curl --fail --location --silent --show-error --max-time 180 \
    -o wildspeed "https://github.com/CluvexStudio/rakhsh/releases/download/v0.2.0/rakhsh-${asset}-unknown-linux-musl"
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
