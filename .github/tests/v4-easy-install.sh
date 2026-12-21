#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export FIXTURE="$work/release" EVENT_LOG="$work/events"
mkdir -p "$FIXTURE" "$work/mock" "$work/public/wildpaqet-v4" "$work/setup/scripts"
bundle="$work/public/wildpaqet-v4"
mkdir -p "$bundle"/{bin,scripts,docs,deploy}
cp "$root/scripts/complete-v4-bundle.sh" "$bundle/scripts/"
touch "$bundle/LICENSE-WildPaqet"

cat > "$work/setup/scripts/setup-v4.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$1" >> "$EVENT_LOG"
case "$1" in
    easy-plan) mkdir -p "$2"; printf '{"admin_token":"fixture"}\n' > "$2/fleet.json" ;;
    architectures) echo linux/amd64 ;;
    deploy) [[ -f $3 && $4 == --dependencies ]] ;;
    enrollment-prepare) printf '{"id":"fixture","architecture":"linux/amd64"}\n' > "$3" ;;
    enrollment-deploy) [[ -f $3 && -f $4 ]] ;;
    upgrade) [[ -f $2/fleet.json && -f $3 ]] ;;
    *) exit 2 ;;
esac
EOF
cp "$work/setup/scripts/setup-v4.sh" "$bundle/scripts/"
tar -czf "$FIXTURE/wildpaqet-v4-setup.tar.gz" -C "$work/setup" scripts
printf 'linux/amd64\n' > "$bundle/bin/PLATFORM.txt"
for engine in wildcontrol wildpaqet wildback wildguard wildspeed; do
    printf '%s fixture\n' "$engine" > "$bundle/bin/$engine"
done
(cd "$bundle/bin" && sha256sum wildcontrol wildpaqet wildback wildguard wildspeed > SHA256SUMS)
mkdir "$bundle/bin/rust-engine-source"
bash "$bundle/scripts/complete-v4-bundle.sh" "$work/current-complete.tar.gz"
(cd "$work" && sha256sum -c current-complete.tar.gz.sha256)
mv "$bundle/bin/wildguard" "$work/wildguard-hidden"
if bash "$bundle/scripts/complete-v4-bundle.sh" "$work/incomplete-current.tar.gz"; then
    echo 'A missing security-rebuilt engine was accepted' >&2
    exit 1
fi
mv "$work/wildguard-hidden" "$bundle/bin/wildguard"
rmdir "$bundle/bin/rust-engine-source"
mv "$bundle/bin/wildguard" "$FIXTURE/hopguard-x86_64-unknown-linux-musl"
mv "$bundle/bin/wildspeed" "$FIXTURE/rakhsh-x86_64-unknown-linux-musl"
tar -czf "$FIXTURE/wildpaqet-v4-linux-amd64.tar.gz" -C "$work/public" wildpaqet-v4
cp "$root/scripts/easy-install-v4.sh" "$FIXTURE/"
(cd "$FIXTURE" && for f in *.tar.gz easy-install-v4.sh; do sha256sum "$f" > "$f.sha256"; done)

cat > "$work/mock/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
resume=false ipv4=false output='' url=''
while (( $# )); do
    case $1 in
        -o) output=$2; shift ;;
        --continue-at) resume=true; shift ;;
        -4) ipv4=true ;;
        https://*) url=$1 ;;
    esac
    shift
done
[[ ${BLOCK_DOWNLOADS:-0} == 0 && $ipv4 == true && -n $output && -n $url ]]
source="$FIXTURE/${url##*/}"
echo "download ${url##*/} resume=$resume" >> "$EVENT_LOG"
if "$resume"; then
    offset=$(wc -c < "$output")
    tail -c "+$((offset + 1))" "$source" >> "$output"
else
    cp "$source" "$output"
fi
EOF
chmod +x "$work/mock/curl"
export PATH="$work/mock:$PATH" WILDPAQET_IPV4_ONLY=1 WILDPAQET_DOWNLOAD_CACHE="$work/cache"
mkdir -p "$work/cache"
head -c 5 "$FIXTURE/wildpaqet-v4-linux-amd64.tar.gz" > "$work/cache/wildpaqet-v4-linux-amd64.tar.gz.part"
export EASY_SCRIPT="$root/scripts/easy-install-v4.sh" TEST_WORK="$work"
script -qec 'bash "$EASY_SCRIPT" "$TEST_WORK/plan"' /dev/null
grep -q '^download wildpaqet-v4-linux-amd64.tar.gz resume=true$' "$EVENT_LOG"
[[ $(grep -n '^easy-plan$' "$EVENT_LOG" | cut -d: -f1) -lt $(grep -n '^download wildpaqet-v4-linux-amd64.tar.gz ' "$EVENT_LOG" | cut -d: -f1) ]]
grep -q '^deploy$' "$EVENT_LOG"

bash "$EASY_SCRIPT" --prepare-offline "$work/offline" amd64
(cd "$work/offline" && sha256sum -c *.sha256)
export BLOCK_DOWNLOADS=1
: > "$EVENT_LOG"
script -qec 'bash "$EASY_SCRIPT" --offline-dir "$TEST_WORK/offline" "$TEST_WORK/offline-plan"' /dev/null
grep -q '^deploy$' "$EVENT_LOG"
! grep -q '^download ' "$EVENT_LOG"
: > "$EVENT_LOG"
script -qec 'bash "$EASY_SCRIPT" --add-server --offline-dir "$TEST_WORK/offline" "$TEST_WORK/plan"' /dev/null
grep -q '^enrollment-prepare$' "$EVENT_LOG"
grep -q '^enrollment-deploy$' "$EVENT_LOG"
! grep -q '^download ' "$EVENT_LOG"
: > "$EVENT_LOG"
script -qec 'bash "$EASY_SCRIPT" --upgrade --offline-dir "$TEST_WORK/offline" "$TEST_WORK/plan"' /dev/null
grep -q '^upgrade$' "$EVENT_LOG"
! grep -q '^download ' "$EVENT_LOG"
echo 'Easy installer download, resumption, cache, offline enrollment and upgrade tests passed.'
