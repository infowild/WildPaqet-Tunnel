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
        goarch=amd64
        ;;
    aarch64)
        goarch=arm64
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
    build_time=$(date -u '+%Y-%m-%d %H:%M:%S UTC')
    git_tag=$(git describe --tags --exact-match HEAD 2>/dev/null || printf unknown)
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=1 go build -trimpath \
        -ldflags "-X 'paqet/cmd/version.BuildTime=$build_time' -X 'paqet/cmd/version.GitTag=$git_tag'" \
        -o "$stage/wildpaqet" ./cmd
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 go build -trimpath -o "$stage/wildcontrol" ./cmd/wildcontrol
)

bash "$root/scripts/build-v4-rust-engines.sh" "$stage"
git clone --quiet --depth 1 --branch v0.7.2 https://github.com/Musixal/Backhaul.git "$stage/backhaul"
python3 "$root/deploy/wildback/patch.py" "$stage/backhaul"
(
    cd "$stage/backhaul"
    go mod verify
    go test -mod=readonly ./internal/wildauth
    GOOS=linux GOARCH="$goarch" CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$stage/wildback" .
)
cat > "$stage/SOURCES.txt" <<'SOURCES'
WildPaqet — MIT, built from this checkout; see core/LICENSE.
WildGuard — HopGuard v1 security rebuild, Apache-2.0.
Source: https://github.com/SamNet-dev/hopguard/tree/4e83f72aded555f636cfddb9efea8d167938669b
WildSpeed — Rakhsh v0.2.0 security rebuild, AGPL-3.0-only.
Source: https://github.com/CluvexStudio/rakhsh/tree/c65495ab3ef363a7ff3aa58a39dabb82b86fc0fc
Shabdiz source: https://github.com/CluvexStudio/shabdiz/tree/c4438844fa6bd6ea96474292b14518a0e14633aa
Patched Rust source, lock files and licenses: rust-engine-source/
WildBack — Backhaul v0.7.2 df7966f8f725837a680ea7b90bd37ea52666c277, AGPL-3.0.
Source: https://github.com/Musixal/Backhaul/tree/v0.7.2 plus deploy/wildback overlays.
Modified engines retain upstream attribution and license obligations.
This directory is intended for installation on servers controlled by the operator.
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
mv -- "$stage/rust-engine-source" "$output/rust-engine-source"
echo "Staged WildPaqet, WildGuard, WildSpeed, WildBack and WildControl in $output"
