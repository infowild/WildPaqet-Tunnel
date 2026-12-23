#!/usr/bin/env bash
set -euo pipefail
umask 077

usage() {
    cat <<'EOF'
Usage (root): uninstall-v4.sh [--dry-run | --apply] [--operator-data] [--plan DIRECTORY]
  --dry-run        Show the local V4 removal steps (default).
  --apply          Stop services and permanently remove local V4 state.
  --operator-data  Also remove this user's default fleet plan and V4 download cache.
  --plan DIRECTORY Remove a specific verified private fleet plan instead of the default.
  --preserve-management-key  Retain the dedicated SSH key for verified fleet cleanup.
EOF
}
apply=false
operator_data=false
preserve_management_key=false
plan=''
while (( $# )); do
    case $1 in
        --dry-run) apply=false ;;
        --apply) apply=true ;;
        --operator-data) operator_data=true ;;
        --preserve-management-key) preserve_management_key=true ;;
        --plan) [[ $# -ge 2 ]] || { usage; exit 2; }; plan=$2; shift ;;
        --help|-h) usage; exit 0 ;;
        *) usage; exit 2 ;;
    esac
    shift
done
[[ $EUID == 0 ]] || { echo 'Run as root.' >&2; exit 2; }
for tool in systemctl getent findmnt realpath; do
    command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 2; }
done
if "$apply" && systemctl is-active --quiet wildcontrol-fleet-update.service; then
    echo 'Wait for the active fleet update to finish before uninstalling.' >&2
    exit 2
fi

units=(wildcontrol-enrollment wildcontrol-lb wildcontrol-vrrp wildcontrol-controller wildcontrol-agent wildcontrol-probe)
accounts=(wildcontrol-controller wildcontrol-agent wildcontrol-probe)
paths=(/etc/wildcontrol /usr/local/libexec/wildpaqet /var/lib/wildcontrol-controller /var/lib/wildcontrol-agent /var/lib/wildcontrol-enrollment /run/wildcontrol-enrollment /run/wildcontrol-vrrp.pid /run/wildcontrol-vrrp-child.pid)
if ! "$preserve_management_key"; then paths+=(/var/lib/wildcontrol-node-cleanup.json); fi
shopt -s nullglob
for link_unit in /etc/systemd/system/wildcontrol-management-link-*.service; do
    name=${link_unit##*/}
    if [[ $name =~ ^wildcontrol-management-link-[A-Za-z0-9_-]{1,64}\.service$ && -f $link_unit && ! -L $link_unit ]] && grep -Fq 'Description=WildControl management link to ' "$link_unit"; then
        units=("${name%.service}" "${units[@]}")
    fi
done
for upload in /tmp/wild-v4-*; do
    if [[ $upload =~ ^/tmp/wild-v4-[A-Za-z0-9]{8}$ && -d $upload && ! -L $upload ]] && { [[ -f $upload/bundle.tar.gz ]] || [[ -d $upload/profile ]] || [[ -d $upload/wildpaqet-v4 ]]; }; then
        paths+=("$upload")
    fi
done
exists() { [[ -e $1 || -L $1 ]]; }
perform() {
    printf '%s' '+ '
    printf '%q ' "$@"
    printf '\n'
    if "$apply"; then "$@"; fi
}
check_path() {
    local path=$1 target mounts
    exists "$path" || return 0
    if [[ $(realpath -m -- "$path") != "$path" ]]; then
        echo "Refusing unexpected symbolic path: $path" >&2; exit 1
    fi
    mounts=$(findmnt -rn -o TARGET)
    while IFS= read -r target; do
        printf -v target '%b' "$target"
        if [[ $target == "$path" || $target == "$path/"* ]]; then
            echo "Refusing to remove mounted storage: $target" >&2; exit 1
        fi
    done <<< "$mounts"
}
remove_path() {
    local path=$1
    exists "$path" || return 0
    perform rm -rf --one-file-system -- "$path"
}
unit_present() {
    local unit=$1 state
    state=$(systemctl show --property=LoadState --value "$unit.service" 2>/dev/null) || {
        [[ $state == not-found ]] || { echo "Cannot inspect systemd unit: $unit" >&2; exit 1; }
    }
    [[ -n $state && $state != not-found ]] || exists "/etc/systemd/system/$unit.service"
}

if "$operator_data"; then
    [[ -n $plan ]] || plan="$HOME/wildpaqet-fleet"
    cache=$(realpath -m -- "${XDG_CACHE_HOME:-$HOME/.cache}/wildpaqet")
    for item in "$cache"/core-v4.*; do
        if [[ $(basename -- "$item") =~ ^core-v4\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]]; then paths+=("$item"); fi
    done
    paths+=("$cache/engines")
    if [[ -f /tmp/wild-install.sh && ! -L /tmp/wild-install.sh ]] && grep -q '^tag=core-v4\.' /tmp/wild-install.sh && grep -Fq 'github.com/infowild/WildPaqet-Tunnel/releases/download/' /tmp/wild-install.sh; then
        paths+=(/tmp/wild-install.sh)
    fi
fi
if [[ -n $plan ]] && exists "$plan"; then
    [[ ! -L $plan ]] || { echo 'Refusing a symbolic fleet plan directory.' >&2; exit 1; }
    plan=$(realpath -e -- "$plan")
    # A fleet plan contains an inventory of server credentials and its private CA.
    # Refuse arbitrary directories even when explicitly supplied.
    python3 - "$plan" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
if p in (pathlib.Path('/'), pathlib.Path.home()) or not (p / 'ca/ca.crt').is_file():
    raise SystemExit('Directory is not a WildControl fleet plan')
cfg = json.loads((p / 'fleet.json').read_text())
if not isinstance(cfg.get('hosts'), list) or not cfg.get('cluster') or not cfg.get('admin_token') or not cfg.get('inventory_hash'):
    raise SystemExit('Directory is not a WildControl fleet plan')
allowed = {'fleet.json', 'inventory.json', 'ca', '.onboarding', '.fleet.json.tmp'} | {node['id'] for node in cfg['hosts']}
if any(item.name not in allowed for item in p.iterdir()):
    raise SystemExit('Fleet plan contains unexpected files; inspect it before removal')
PY
    paths+=("$plan")
fi

declare -A cert_names=()
# The hook is unique to V4. The fleet CA additionally identifies a lineage
# created by a partially completed installation before its hook was written.
for hook in /etc/letsencrypt/renewal-hooks/deploy/50-wildcontrol-*; do
    name=${hook##*/50-}
    if [[ $name =~ ^wildcontrol-[A-Za-z0-9_-]+$ && -f $hook && ! -L $hook ]] && grep -Fq "'/usr/local/libexec/wildpaqet/install-panel-certificate.sh' --refresh" "$hook" && grep -Fq "/etc/letsencrypt/live/$name" "$hook"; then
        cert_names["$name"]=1
    fi
done
if [[ -f /etc/wildcontrol/fleet-ca.crt && -f /etc/wildcontrol/controller.json ]] && grep -Fq '/etc/wildcontrol/controller-acme.pem' /etc/wildcontrol/controller.json; then
    if subject=$(openssl x509 -in /etc/wildcontrol/fleet-ca.crt -noout -subject -nameopt RFC2253 2>/dev/null) && [[ $subject =~ ^subject=CN=WildControl-([A-Za-z0-9_-]+)$ ]]; then
        cert_names["wildcontrol-${BASH_REMATCH[1]}"]=1
    fi
fi
for name in "${!cert_names[@]}"; do
    for cert_path in "/etc/letsencrypt/live/$name" "/etc/letsencrypt/archive/$name" "/etc/letsencrypt/renewal/$name.conf"; do
        check_path "$cert_path"
        if exists "$cert_path"; then command -v certbot >/dev/null || { echo "Certbot is required to delete $name" >&2; exit 1; }; fi
    done
    paths+=("/etc/letsencrypt/renewal-hooks/deploy/50-$name")
done
database=false
if [[ -f /etc/wildcontrol/controller.json ]] && grep -q '"database"[[:space:]]*:' /etc/wildcontrol/controller.json; then database=true; fi

for unit in "${units[@]}"; do
    paths+=("/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.service.d")
done
for path in "${paths[@]}"; do check_path "$path"; done
for account in "${accounts[@]}"; do
    if entry=$(getent passwd "$account"); then
        IFS=: read -r unused password uid gid gecos home shell <<< "$entry"
        if [[ $uid == 0 || $shell != */nologin ]]; then echo "Unexpected service account; inspect $account manually" >&2; exit 1; fi
    fi
    if entry=$(getent group "$account"); then
        IFS=: read -r unused password gid members <<< "$entry"
        if [[ -n $members && $members != "$account" ]]; then echo "Shared group: $account; inspect manually" >&2; exit 1; fi
    fi
done
for unit in "${units[@]}"; do
    link="/etc/systemd/system/multi-user.target.wants/$unit.service"
    if [[ -L $link ]]; then perform rm -f -- "$link"; fi
done

# Stop VRRP and its virtual addresses before the remaining control plane.
# systemd stops the Agent's entire cgroup, including its four native engines.
for unit in "${units[@]}"; do
    if unit_present "$unit"; then
        perform systemctl stop "$unit.service"
        perform systemctl disable "$unit.service"
        if "$apply"; then
            state=$(systemctl show --property=ActiveState --value "$unit.service")
            [[ $state == inactive || $state == failed ]] || { echo "Unit still active: $unit ($state)" >&2; exit 1; }
        fi
    fi
done
if "$apply" && [[ -f /etc/wildcontrol/keepalived.conf ]] && command -v ip >/dev/null; then
    while read -r vip device; do
        if ip -o -4 address show dev "$device" | awk -v vip="$vip" '$4 == vip {found=1} END {exit !found}'; then
            echo "VRRP address remains on $device: $vip. Inspect it before continuing removal." >&2; exit 1
        fi
    done < <(awk '/^[[:space:]]*virtual_ipaddress[[:space:]]*\{/ {in_vip=1; next} in_vip && $1 == "}" {in_vip=0} in_vip && $2 == "dev" {print $1, $3}' /etc/wildcontrol/keepalived.conf)
fi
for name in "${!cert_names[@]}"; do
    if exists "/etc/letsencrypt/live/$name" || exists "/etc/letsencrypt/archive/$name" || exists "/etc/letsencrypt/renewal/$name.conf"; then
        perform certbot delete --non-interactive --cert-name "$name"
        if "$apply"; then
            for cert_path in "/etc/letsencrypt/live/$name" "/etc/letsencrypt/archive/$name" "/etc/letsencrypt/renewal/$name.conf"; do
                if exists "$cert_path"; then echo "Certificate artifact remains: $cert_path" >&2; exit 1; fi
            done
        fi
    fi
done
if [[ -f /etc/wildcontrol/managed-ssh.json ]] && ! "$preserve_management_key"; then
    echo '+ Remove the dedicated WildControl management key from its SSH account'
    if "$apply"; then
        python3 - /etc/wildcontrol/managed-ssh.json <<'PY'
import json, os, pathlib, pwd, re, stat, sys, tempfile
marker = pathlib.Path(sys.argv[1])
if marker.is_symlink() or marker.stat().st_uid != 0 or marker.stat().st_mode & 0o077:
    raise SystemExit("Unsafe management key marker")
record = json.loads(marker.read_text())
user, key = record["user"], record["key"]
if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", user) or not re.fullmatch(
    r"no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 [A-Za-z0-9+/=]+ wp-managed-[0-9a-f]{24}", key
):
    raise SystemExit("Invalid management key marker")
try:
    account = pwd.getpwnam(user)
except KeyError:
    raise SystemExit(0)
os.initgroups(account.pw_name, account.pw_gid)
os.setgid(account.pw_gid)
os.setuid(account.pw_uid)
path = pathlib.Path(account.pw_dir) / ".ssh/authorized_keys"
try:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise SystemExit("Unexpected authorized_keys file")
        lines = source.readlines()
except FileNotFoundError:
    raise SystemExit(0)
remaining = [line for line in lines if line.rstrip(b"\r\n") != key.encode()]
if remaining != lines:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as staged:
        temporary = pathlib.Path(staged.name)
        try:
            staged.writelines(remaining)
            staged.flush()
            os.fsync(staged.fileno())
            temporary.chmod(0o600)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)
PY
    fi
fi
for path in "${paths[@]}"; do remove_path "$path"; done
perform systemctl daemon-reload
if "$apply"; then
    for unit in "${units[@]}"; do systemctl reset-failed "$unit.service" 2>/dev/null || true; done
fi

for account in "${accounts[@]}"; do
    if entry=$(getent passwd "$account"); then
        IFS=: read -r unused password uid gid gecos home shell <<< "$entry"
        if [[ $uid == 0 || $shell != */nologin ]]; then echo "Unexpected service account; inspect $account manually" >&2; exit 1; fi
        perform userdel "$account"
    fi
    if entry=$(getent group "$account"); then
        IFS=: read -r unused password gid members <<< "$entry"
        # In dry-run the service user may still exist. Other members always
        # require manual inspection rather than deleting a shared group.
        if [[ -z $members || $members == "$account" ]]; then
            if "$apply"; then
                perform groupdel "$account"
            else
                echo "+ remove group $account if it remains after userdel"
            fi
        else
            echo "Shared group remains: $account" >&2; exit 1
        fi
    fi
done
if "$apply"; then
    for path in "${paths[@]}"; do
        if exists "$path"; then echo "V4 artifact remains: $path" >&2; exit 1; fi
    done
    for unit in "${units[@]}"; do
        if unit_present "$unit"; then echo "V4 unit remains: $unit" >&2; exit 1; fi
        if [[ -L /etc/systemd/system/multi-user.target.wants/$unit.service ]]; then echo "V4 enablement link remains: $unit" >&2; exit 1; fi
    done
    for account in "${accounts[@]}"; do
        if getent passwd "$account" >/dev/null || getent group "$account" >/dev/null; then echo "V4 service account or group remains: $account" >&2; exit 1; fi
    done
    echo 'Verified: local WildPaqet V4 services, files and state removed.'
else
    echo 'Dry run complete. Use --apply to perform the displayed removal.'
fi
if "$database"; then echo 'Shared PostgreSQL state must be removed by the database administrator after every Controller is stopped.'; fi
echo 'Shared apt packages, operator SSH keys, system journal and host firewall are outside this removal.'
