#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -ne 1 || $1 != *.tar.gz ]]; then
    echo 'Usage: package-v4-linux.sh NEW_ARCHIVE.tar.gz' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
archive=$(realpath -m -- "$1")
if [[ -e $archive || -e $archive.sha256 || ! -d $(dirname -- "$archive") ]]; then
    echo 'Choose a new archive in an existing directory' >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bundle="$work/wildpaqet-v4"
mkdir -p -- "$bundle/scripts" "$bundle/docs" "$bundle/deploy/systemd" "$bundle/deploy/postgres" "$bundle/deploy/examples" "$bundle/deploy/haproxy" "$bundle/deploy/wildback"
bash "$root/scripts/stage-v4-linux.sh" "$bundle/bin"
install -m 0755 "$root/scripts/install-v4-service.sh" "$bundle/scripts/"
install -m 0755 "$root/scripts/setup-v4.sh" "$root/scripts/setup-v4.py" "$bundle/scripts/"
install -m 0755 "$root/scripts/migrate-controller-v4.py" "$bundle/scripts/"
install -m 0644 "$root/scripts/panel_overlay.py" "$bundle/scripts/"
install -d -m 0755 "$bundle/deploy/panel-ui"
install -m 0644 "$root/core/internal/control/web/"{index.html,panel.css,panel.js} "$bundle/deploy/panel-ui/"
install -m 0755 "$root/scripts/enrollment_service.py" "$root/scripts/fleet_update.py" "$root/scripts/ssh-askpass.sh" "$root/scripts/remove-enrolled-node.py" "$bundle/scripts/"
install -m 0755 "$root/scripts/build-v4-rust-engines.sh" "$bundle/scripts/"
mkdir "$bundle/deploy/rust-engines"
install -m 0644 "$root/deploy/rust-engines/"*.py "$root/deploy/rust-engines/"*.lock "$bundle/deploy/rust-engines/"
install -m 0755 "$root/scripts/complete-v4-bundle.sh" "$bundle/scripts/"
install -m 0755 "$root/scripts/easy-install-v4.sh" "$bundle/scripts/"
install -m 0755 "$root/scripts/uninstall-v4.sh" "$bundle/scripts/"
install -m 0755 "$root/scripts/install-panel-certificate.sh" "$bundle/scripts/"
install -m 0644 "$root/deploy/wildback/"*.go "$root/deploy/wildback/patch.py" "$root/deploy/wildback/"*.lock "$bundle/deploy/wildback/"
install -m 0644 "$root/deploy/wildback/LICENSE" "$bundle/deploy/wildback/"
install -m 0644 "$root/deploy/systemd/"*.service "$bundle/deploy/systemd/"
install -m 0644 "$root/deploy/postgres/schema.sql" "$bundle/deploy/postgres/"
install -m 0644 "$root/deploy/haproxy/wildcontrol.cfg.example" "$bundle/deploy/haproxy/"
install -m 0644 "$root/deploy/examples/"*.json "$bundle/deploy/examples/"
install -m 0644 "$root/docs/V4-CONTROL.md" "$root/docs/V4-ARCHITECTURE.md" "$root/docs/V4-HA.md" "$root/docs/V4-SECURITY.md" "$root/docs/V4-AUTOMATION.md" "$root/docs/V4-WILDBACK.md" "$bundle/docs/"
install -m 0644 "$root/core/LICENSE" "$bundle/LICENSE-WildPaqet"
tar --owner=0 --group=0 --numeric-owner -czf "$work/package.tar.gz" -C "$work" wildpaqet-v4
set -o noclobber
cat "$work/package.tar.gz" > "$archive"
(
    cd -- "$(dirname -- "$archive")"
    sha256sum -- "$(basename -- "$archive")" > "$(basename -- "$archive").sha256"
)
echo "Created local deployment archive $archive and SHA-256 checksum"
