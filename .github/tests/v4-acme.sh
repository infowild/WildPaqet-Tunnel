#!/usr/bin/env bash
# Run only in a disposable mount and network namespace. The ACME issuer is a
# fixture; actual OpenSSL trust, key and renewal handling is exercised.
set -euo pipefail
umask 077
if [[ $EUID -ne 0 || $(readlink /proc/self/ns/mnt) == $(readlink /proc/1/ns/mnt) || $(readlink /proc/self/ns/net) == $(readlink /proc/1/ns/net) ]]; then
    echo 'Use sudo unshare --mount --net --propagation private bash .github/tests/v4-acme.sh' >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
lab=$(mktemp -d /tmp/wild-acme-lab.XXXXXXXX)
mounts=()
cleanup() {
    for ((index=${#mounts[@]}-1; index>=0; index--)); do umount "${mounts[index]}"; done
    rm -rf -- "$lab"
}
trap cleanup EXIT
for path in /etc /usr/local; do
    name=${path//\//_}
    mkdir -p "$lab/$name/upper" "$lab/$name/work"
    mount -t overlay overlay -o "lowerdir=$path,upperdir=$lab/$name/upper,workdir=$lab/$name/work" "$path"
    mounts+=("$path")
done
mkdir -p /etc/wildcontrol /etc/letsencrypt/live/wildcontrol-fixture "$lab/mock" "$lab/certs"
chmod 0755 /etc/wildcontrol
if ! getent passwd wildcontrol-controller >/dev/null; then
    useradd --system --user-group --no-create-home --no-log-init --shell /usr/sbin/nologin wildcontrol-controller
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=WildControl-ACME-Lab \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$lab/ca.key" -out "$lab/ca.crt" >/dev/null 2>&1
cat "$lab/ca.crt" >> /etc/ssl/certs/ca-certificates.crt
make_leaf() {
    local subject=$1
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$subject" > "$lab/certs/ext"
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$subject" -keyout "$lab/certs/privkey.pem" -out "$lab/certs/csr" >/dev/null 2>&1
    openssl x509 -req -in "$lab/certs/csr" -CA "$lab/ca.crt" -CAkey "$lab/ca.key" -CAcreateserial -days 2 \
        -extfile "$lab/certs/ext" -out "$lab/certs/cert.pem" >/dev/null 2>&1
    cp "$lab/ca.crt" "$lab/certs/chain.pem"
    cat "$lab/certs/cert.pem" "$lab/certs/chain.pem" > "$lab/certs/fullchain.pem"
}
make_leaf panel.example.test
export WILD_ACME_LAB="$lab"
cat > "$lab/mock/certbot" <<'EOF'
#!/usr/bin/env bash
set -e
[[ " $* " == *" -d panel.example.test "* ]]
if [[ -n ${WILD_ACME_WEBROOT:-} ]]; then
    [[ " $* " == *" --webroot -w $WILD_ACME_WEBROOT "* && " $* " != *" --standalone "* ]]
else
    [[ " $* " == *" --standalone "* ]]
fi
cp "$WILD_ACME_LAB/certs/"*.pem /etc/letsencrypt/live/wildcontrol-fixture/
EOF
cat > "$lab/mock/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$WILD_ACME_LAB/systemctl"
if [[ "$1" == is-active ]]; then [[ ${WILD_ACME_ACTIVE:-0} == 1 ]]; fi
EOF
chmod 0755 "$lab/mock/"*
export PATH="$lab/mock:$PATH"
bash "$root/scripts/install-panel-certificate.sh" panel.example.test admin@example.test wildcontrol-fixture
test "$(stat -c '%a %G' /etc/wildcontrol/controller-acme.pem)" = '640 wildcontrol-controller'
test -x /etc/letsencrypt/renewal-hooks/deploy/50-wildcontrol-fixture
grep -q 'enable --now certbot.timer' "$lab/systemctl"
mkdir -p "$lab/webroot"
WILD_ACME_WEBROOT="$lab/webroot" bash "$root/scripts/install-panel-certificate.sh" \
    panel.example.test admin@example.test wildcontrol-fixture "$lab/webroot"
before=$(sha256sum /etc/wildcontrol/controller-acme.pem)
make_leaf panel.example.test
cp "$lab/certs/"*.pem /etc/letsencrypt/live/wildcontrol-fixture/
export WILD_ACME_ACTIVE=1 RENEWED_LINEAGE=/etc/letsencrypt/live/wildcontrol-fixture
bash /etc/letsencrypt/renewal-hooks/deploy/50-wildcontrol-fixture
after=$(sha256sum /etc/wildcontrol/controller-acme.pem)
[[ $before != "$after" ]]
bash /etc/letsencrypt/renewal-hooks/deploy/50-wildcontrol-fixture
[[ $(grep -c 'restart wildcontrol-controller' "$lab/systemctl") == 1 ]]
make_leaf wrong.example.test
cp "$lab/certs/"*.pem /etc/letsencrypt/live/wildcontrol-fixture/
if bash /etc/letsencrypt/renewal-hooks/deploy/50-wildcontrol-fixture; then exit 1; fi
[[ $(sha256sum /etc/wildcontrol/controller-acme.pem) == "$after" ]]
echo 'PASS panel certificate installation, permissions, renewal and wrong-domain rollback (ACME issuer fixture).'
