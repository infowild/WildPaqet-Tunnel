#!/usr/bin/env bash
# Run only in a private mount namespace as root. The test installs synthetic
# paths and mocks systemd, accounts and Certbot; it never stops host services.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
work=$(mktemp -d /var/tmp/wild-v4-uninstall-XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{etc,var-lib,usr-local,run,tmp,home,mock}
export HOME="$work/home" EVENT_LOG="$work/events" ACCOUNTS="$work/accounts"
export PATH="$work/mock:/usr/bin:/bin"
for pair in 'etc /etc' 'var-lib /var/lib' 'usr-local /usr/local' 'run /run' 'tmp /tmp'; do
    read -r source target <<< "$pair"
    mount --bind "$work/$source" "$target"
done
mkdir -p /etc/wildcontrol /usr/local/libexec/wildpaqet /var/lib/wildcontrol-{agent,controller,enrollment} /run/wildcontrol-enrollment
mkdir -p /etc/systemd/system/{wildcontrol-agent.service.d,multi-user.target.wants}
mkdir -p /etc/letsencrypt/{live,archive,renewal,renewal-hooks/deploy}
mkdir -p /etc/letsencrypt/{live,archive}/{wildcontrol-fixture,unrelated-cert}
mkdir -p /tmp/wild-v4-Abc12345/profile /tmp/wild-v4-unrelated
for unit in agent controller probe lb vrrp enrollment; do
    touch "/etc/systemd/system/wildcontrol-$unit.service"
    ln -s "../wildcontrol-$unit.service" "/etc/systemd/system/multi-user.target.wants/wildcontrol-$unit.service"
done
touch /etc/systemd/system/unrelated.service /etc/wildcontrol/controller.json /etc/systemd/system/wildcontrol-agent.service.d/fleet-trust.conf
touch /etc/letsencrypt/renewal/{wildcontrol-fixture,unrelated-cert}.conf
touch /etc/letsencrypt/renewal-hooks/deploy/other-hook
cat > /etc/letsencrypt/renewal-hooks/deploy/50-wildcontrol-fixture <<'EOF'
[[ ${RENEWED_LINEAGE:-} == '/etc/letsencrypt/live/wildcontrol-fixture' ]] || exit 0
exec '/usr/local/libexec/wildpaqet/install-panel-certificate.sh' --refresh 'example.com' '/etc/letsencrypt/live/wildcontrol-fixture'
EOF
touch /usr/local/libexec/wildpaqet/wildcontrol /run/wildcontrol-vrrp.pid /etc/iptables.fixture /etc/unrelated.conf
printf 'root:x:0:0:root:%s:/bin/bash\n' "$HOME" > /etc/passwd
printf 'root:x:0:\n' > /etc/group
mkdir -m 0700 "$HOME/.ssh"
managed_key='no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA wp-managed-aaaaaaaaaaaaaaaaaaaaaaaa'
operator_key='ssh-ed25519 BBBB operator'
printf '%s\n%s\n' "$operator_key" "$managed_key" > "$HOME/.ssh/authorized_keys"
chmod 0600 "$HOME/.ssh/authorized_keys"
printf '{"user":"root","key":"%s"}\n' "$managed_key" > /etc/wildcontrol/managed-ssh.json
chmod 0600 /etc/wildcontrol/managed-ssh.json
mkdir -p "$HOME/wildpaqet-fleet/ca" "$HOME/.cache/wildpaqet/core-v4.0.0-rc.4" "$HOME/.cache/wildpaqet/other"
touch "$HOME/wildpaqet-fleet/ca/ca.crt"
printf '{"hosts":[],"cluster":"fixture","admin_token":"test","inventory_hash":"test"}' > "$HOME/wildpaqet-fleet/fleet.json"
for account in wildcontrol-controller wildcontrol-agent wildcontrol-probe; do
    touch "$ACCOUNTS.$account.user" "$ACCOUNTS.$account.group"
done

cat > "$work/mock/systemctl" <<'EOF'
#!/usr/bin/env bash
set -eu
echo "systemctl $*" >> "$EVENT_LOG"
case $1 in
    show)
        unit=$4
        case $2 in
            --property=LoadState) if [[ -f /etc/systemd/system/$unit ]]; then echo loaded; else echo not-found; fi ;;
            --property=ActiveState) echo inactive ;;
        esac ;;
    disable) rm -f -- "/etc/systemd/system/multi-user.target.wants/$2" ;;
    stop|daemon-reload|reset-failed) ;;
    *) exit 2 ;;
esac
EOF
cat > "$work/mock/getent" <<'EOF'
#!/usr/bin/env bash
set -eu
case $1 in
    passwd) [[ -f $ACCOUNTS.$2.user ]] && echo "$2:x:987:987::/nonexistent:/usr/sbin/nologin" ;;
    group) [[ -f $ACCOUNTS.$2.group ]] && echo "$2:x:987:" ;;
esac
EOF
cat > "$work/mock/userdel" <<'EOF'
#!/usr/bin/env bash
rm -f -- "$ACCOUNTS.$1.user"
EOF
cat > "$work/mock/groupdel" <<'EOF'
#!/usr/bin/env bash
rm -f -- "$ACCOUNTS.$1.group"
EOF
cat > "$work/mock/certbot" <<'EOF'
#!/usr/bin/env bash
set -eu
[[ $* == 'delete --non-interactive --cert-name wildcontrol-fixture' ]]
rm -rf -- /etc/letsencrypt/live/wildcontrol-fixture /etc/letsencrypt/archive/wildcontrol-fixture /etc/letsencrypt/renewal/wildcontrol-fixture.conf
EOF
chmod +x "$work/mock/"*
bash "$root/scripts/uninstall-v4.sh" --dry-run --operator-data
test -f /etc/wildcontrol/controller.json
test -f "$HOME/wildpaqet-fleet/fleet.json"
test -f /etc/letsencrypt/renewal/wildcontrol-fixture.conf
grep -Fxq "$managed_key" "$HOME/.ssh/authorized_keys"
! grep -q '^systemctl stop ' "$EVENT_LOG"
bash "$root/scripts/uninstall-v4.sh" --apply --operator-data
for path in /etc/wildcontrol /usr/local/libexec/wildpaqet /var/lib/wildcontrol-{agent,controller,enrollment} /run/wildcontrol-enrollment /etc/systemd/system/wildcontrol-agent.service.d /etc/letsencrypt/live/wildcontrol-fixture /tmp/wild-v4-Abc12345 "$HOME/wildpaqet-fleet" "$HOME/.cache/wildpaqet/core-v4.0.0-rc.4"; do
    [[ ! -e $path ]]
done
for path in /etc/systemd/system/unrelated.service /etc/letsencrypt/live/unrelated-cert /etc/letsencrypt/renewal-hooks/deploy/other-hook /etc/iptables.fixture /tmp/wild-v4-unrelated "$HOME/.cache/wildpaqet/other"; do
    [[ -e $path ]]
done
[[ $(grep -c '^systemctl stop ' "$EVENT_LOG") == 6 ]]
[[ $(cat "$HOME/.ssh/authorized_keys") == "$operator_key" ]]
[[ $(find "$work" -maxdepth 1 -name 'accounts.*' | wc -l) == 0 ]]
bash "$root/scripts/uninstall-v4.sh" --apply --operator-data
echo 'V4 uninstall dry-run, cleanup, shared-resource preservation and retry passed.'

# Exercise the same verified remote cleanup used by the panel against a
# separate leaf installation. The original operator key must survive until
# and after dedicated-key cleanup.
mkdir -p /etc/wildcontrol /usr/local/libexec/wildpaqet /var/lib/wildcontrol-agent /tmp/wild-v4-DeF12345/profile
touch /usr/local/libexec/wildpaqet/wildcontrol /tmp/wild-v4-DeF12345/profile/agent.json
for unit in agent probe; do
    touch "/etc/systemd/system/wildcontrol-$unit.service"
    touch "$ACCOUNTS.wildcontrol-$unit.user" "$ACCOUNTS.wildcontrol-$unit.group"
done
printf '%s\n' "$managed_key" >> "$HOME/.ssh/authorized_keys"
printf '{"user":"root","key":"%s"}\n' "$managed_key" > /etc/wildcontrol/managed-ssh.json
chmod 0600 /etc/wildcontrol/managed-ssh.json
printf '{"id":"iran","token":"agent-fixture"}\n' > /etc/wildcontrol/agent.json
printf '{"token":"probe-fixture"}\n' > /etc/wildcontrol/probe-server.json
printf 'ca-fixture\n' > /etc/wildcontrol/fleet-ca.crt
python3 - "$root" "$managed_key" "$operator_key" <<'PY'
import base64, hashlib, json, os, pathlib, subprocess, sys
root, key, operator = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
request = {"id": "iran", "agent_digest": hashlib.sha256(b"agent-fixture").hexdigest(),
           "probe_digest": hashlib.sha256(b"probe-fixture").hexdigest(),
           "ca_digest": hashlib.sha256(pathlib.Path("/etc/wildcontrol/fleet-ca.crt").read_bytes()).hexdigest(),
           "authorization": {"user": "root", "key": key}, "uploads": ["/tmp/wild-v4-DeF12345"],
           "uninstaller": base64.b64encode((root / "scripts/uninstall-v4.sh").read_bytes()).decode()}
def cleanup(action, **changes):
    return subprocess.run(["python3", str(root / "scripts/remove-enrolled-node.py")],
                          input=json.dumps(dict(request, action=action, **changes)), text=True, capture_output=True)
assert cleanup("uninstall", id="other").returncode == 61
assert pathlib.Path("/etc/wildcontrol/agent.json").is_file()
assert cleanup("inspect").returncode == 0
assert cleanup("verify").returncode == 0
assert cleanup("verify", id="other").returncode == 61
result = cleanup("uninstall")
assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
assert "WILDCONTROL_CLEANUP_CONFIRMED" in result.stdout
authorized = pathlib.Path(os.environ["HOME"]) / ".ssh/authorized_keys"
assert key in authorized.read_text().splitlines()
assert not pathlib.Path("/etc/wildcontrol").exists()
assert cleanup("verify").returncode == 61
assert not pathlib.Path("/var/lib/wildcontrol-node-cleanup.json").exists()
assert not pathlib.Path("/tmp/wild-v4-DeF12345").exists()
assert pathlib.Path("/etc/unrelated.conf").exists()
assert cleanup("key").returncode == 0
assert authorized.read_text().splitlines() == [operator]
assert cleanup("uninstall").returncode == 0
print("Verified panel leaf cleanup, ownership rejection, dedicated key removal and retry PASS")
PY
