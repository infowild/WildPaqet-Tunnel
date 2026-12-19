#!/usr/bin/env bash
set -euo pipefail
umask 077

# Stage local development binaries. The legacy manager command also uses the
# name wildpaqet, so the engine should live in a separate executable directory.
if [[ $# != 1 || $(uname -s) != Linux ]]; then
    echo 'Usage: stage-v4-linux-amd64.sh NEW_OUTPUT_DIRECTORY (Linux x86_64 or aarch64)' >&2
    exit 2
fi
case $(uname -m) in
    x86_64)
        goarch=amd64; assetarch=x86_64
        guard_hash=930cdce5e42846bb8113789cccdafd9407e8b5e9dd0cf4839ecdf310a3544458
        speed_hash=87b8ae0b27222d950fd2b9f38abf62d53b7d2d539a3d58fbc856e9ca8e5308e0
        ;;
    aarch64)
        goarch=arm64; assetarch=aarch64
        guard_hash=d062749f41b428fd6149e166656d2db95d356715d7fcdcfb3e4a2255fd5ad543
        speed_hash=c03bbe697f4c556fea5dcf79f8a6d7e56208bbf1a6dcc97eba2548376422fe9e
        ;;
    *) echo 'Unsupported architecture' >&2; exit 2 ;;
esac

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output=$1
if [[ -e $output ]]; then
    echo 'Output directory already exists' >&2
    exit 2
fi
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

(
    cd "$root/core"
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=1 go build -trimpath -o "$stage/wildpaqet" ./cmd
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -o "$stage/wildcontrol" ./cmd/wildcontrol
)

curl --fail --location --silent --show-error --max-time 120 \
    -o "$stage/wildguard" "https://github.com/SamNet-dev/hopguard/releases/download/v1/hopguard-${assetarch}-unknown-linux-musl"
curl --fail --location --silent --show-error --max-time 120 \
    -o "$stage/wildspeed" "https://github.com/CluvexStudio/rakhsh/releases/download/v0.2.0/rakhsh-${assetarch}-unknown-linux-musl"
git clone --quiet --depth 1 --branch v0.7.2 https://github.com/Musixal/Backhaul.git "$stage/backhaul"
python3 "$root/deploy/wildback/patch.py" "$stage/backhaul"
(
    cd "$stage/backhaul"
    go mod verify
    go test -mod=readonly ./internal/wildauth
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$stage/wildback" .
)
(
    cd "$stage"
    printf '%s  wildguard\n%s  wildspeed\n' "$guard_hash" "$speed_hash" | sha256sum --check
)

cat > "$stage/SOURCES.txt" <<'SOURCES'
WildPaqet — MIT, built from this checkout; see core/LICENSE.
WildGuard — HopGuard v1 official binary, Apache-2.0.
Source: https://github.com/SamNet-dev/hopguard/tree/v1
WildSpeed — Rakhsh v0.2.0 official binary, AGPL-3.0-only.
Source: https://github.com/CluvexStudio/rakhsh/tree/v0.2.0
WildBack — Backhaul v0.7.2 df7966f8f725837a680ea7b90bd37ea52666c277, AGPL-3.0.
Source: https://github.com/Musixal/Backhaul/tree/v0.7.2 plus deploy/wildback overlays.
These external binaries retain upstream version strings and license obligations.
This directory is intended for installation on servers controlled by the operator.
The public release bundle omits the two unmodified upstream executable files.
The operator obtains those files directly from their official releases using complete-v4-bundle.sh.
SOURCES

(
    cd "$stage"
    sha256sum wildpaqet wildcontrol wildguard wildspeed wildback > SHA256SUMS
)

mkdir -- "$output"
install -m 0755 "$stage/wildpaqet" "$stage/wildcontrol" "$stage/wildguard" "$stage/wildspeed" "$stage/wildback" "$output/"
install -m 0644 "$stage/SOURCES.txt" "$stage/SHA256SUMS" "$output/"
printf 'linux/%s\n' "$goarch" > "$output/PLATFORM.txt"
mkdir "$output/wildback-source"
git -C "$stage/backhaul" archive HEAD | tar -x -C "$output/wildback-source"
cp -a "$stage/backhaul/main.go" "$stage/backhaul/cmd" "$stage/backhaul/config" "$stage/backhaul/internal" "$stage/backhaul/go.mod" "$stage/backhaul/go.sum" "$output/wildback-source/"
cp "$root/docs/V4-WILDBACK.md" "$output/wildback-source/WILDBACK-MODIFICATIONS.md"
echo "Staged WildPaqet, WildGuard, WildSpeed, WildBack and WildControl in $output"
