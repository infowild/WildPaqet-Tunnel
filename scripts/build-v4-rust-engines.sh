#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# != 1 || ! -d $1 ]]; then
    echo 'Usage: build-v4-rust-engines.sh EXISTING_OUTPUT_DIRECTORY' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
output=$(realpath -- "$1")
case $(uname -m) in
    x86_64)
        target=x86_64-unknown-linux-musl
        export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-$CC_x86_64_unknown_linux_musl}"
        ;;
    aarch64)
        target=aarch64-unknown-linux-musl
        export CC_aarch64_unknown_linux_musl="${CC_aarch64_unknown_linux_musl:-musl-gcc}"
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-$CC_aarch64_unknown_linux_musl}"
        ;;
    *) echo 'Unsupported Rust target architecture' >&2; exit 2 ;;
esac
for tool in cargo rustc git python3 tar; do
    command -v "$tool" >/dev/null || { echo "Missing Rust build prerequisite: $tool" >&2; exit 2; }
done
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

checkout() {
    local name=$1 repository=$2 commit=$3
    git init --quiet "$work/$name"
    git -C "$work/$name" fetch --quiet --depth 1 "$repository" "$commit"
    git -C "$work/$name" checkout --quiet --detach FETCH_HEAD
    [[ $(git -C "$work/$name" rev-parse HEAD) == "$commit" ]]
}
checkout hopguard https://github.com/SamNet-dev/hopguard.git 4e83f72aded555f636cfddb9efea8d167938669b
checkout rakhsh https://github.com/CluvexStudio/rakhsh.git c65495ab3ef363a7ff3aa58a39dabb82b86fc0fc
checkout shabdiz https://github.com/CluvexStudio/shabdiz.git c4438844fa6bd6ea96474292b14518a0e14633aa
python3 "$root/deploy/rust-engines/patch.py" "$work"
cp -- "$root/deploy/rust-engines/hopguard.Cargo.lock" "$work/hopguard/Cargo.lock"
cp -- "$root/deploy/rust-engines/rakhsh.Cargo.lock" "$work/rakhsh/Cargo.lock"
export CARGO_TARGET_DIR=$(realpath -m -- "${CARGO_TARGET_DIR:-$work/target}")
export CARGO_NET_GIT_FETCH_WITH_CLI=true
(
    cd "$work/hopguard"
    cargo build --locked --release --target "$target" --bin hopguard
)
(
    cd "$work/rakhsh"
    cargo build --locked --release --target "$target" -p rakhsh --bin rakhsh
)
install -m 0755 "$CARGO_TARGET_DIR/$target/release/hopguard" "$output/wildguard"
install -m 0755 "$CARGO_TARGET_DIR/$target/release/rakhsh" "$output/wildspeed"

# Include the exact patched corresponding source, lock files and licenses.
mkdir "$output/rust-engine-source"
tar --exclude=.git --exclude=target -C "$work" -cf - hopguard rakhsh shabdiz |
    tar -xf - -C "$output/rust-engine-source"
cp "$root/deploy/rust-engines/patch.py" "$output/rust-engine-source/"
rustc --version > "$output/rust-engine-source/RUSTC.txt"
