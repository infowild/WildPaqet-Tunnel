#!/usr/bin/env bash
set -euo pipefail
umask 077
if [[ $EUID -ne 0 ]]; then echo 'Panel certificate installation requires root' >&2; exit 2; fi

refresh() (
    local domain=$1 lineage=$2 destination=/etc/wildcontrol/controller-acme.pem
    [[ $lineage =~ ^/etc/letsencrypt/live/wildcontrol-[A-Za-z0-9_-]+$ ]] || exit 2
    [[ $domain =~ ^[A-Za-z0-9][A-Za-z0-9.-]+$ ]] || exit 2
    openssl verify -verify_hostname "$domain" -CAfile /etc/ssl/certs/ca-certificates.crt \
        -untrusted "$lineage/chain.pem" "$lineage/cert.pem"
    [[ $(openssl x509 -in "$lineage/fullchain.pem" -pubkey -noout) == $(openssl pkey -in "$lineage/privkey.pem" -pubout) ]] || { echo 'Panel certificate and key do not match' >&2; exit 2; }
    if [[ -L $destination || ( -e $destination && ( ! -f $destination || $(stat -c '%u' -- "$destination") -ne 0 ) ) ]]; then
        echo 'Panel certificate destination must be a root-owned regular file' >&2
        exit 2
    fi
    previous=''
    temporary=$(mktemp /etc/wildcontrol/.controller-acme.XXXXXX)
    trap 'rm -f -- "$temporary"; if [[ -n $previous ]]; then rm -f -- "$previous"; fi' EXIT
    cat "$lineage/fullchain.pem" "$lineage/privkey.pem" > "$temporary"
    chown root:wildcontrol-controller "$temporary"
    chmod 0640 "$temporary"
    if [[ -f $destination ]] && cmp -s "$temporary" "$destination"; then return; fi
    if [[ -f $destination ]]; then
        previous=$(mktemp /etc/wildcontrol/.controller-previous.XXXXXX)
        cp --preserve=mode,ownership -- "$destination" "$previous"
    fi
    mv -f -- "$temporary" "$destination"
    if systemctl is-active --quiet wildcontrol-controller; then
        if ! systemctl restart wildcontrol-controller; then
            if [[ -n $previous ]]; then
                mv -f -- "$previous" "$destination"
                systemctl restart wildcontrol-controller || true
            fi
            echo 'Controller restart failed after certificate renewal' >&2
            return 1
        fi
    fi
)

if [[ ${1:-} == --refresh && $# == 3 ]]; then
    refresh "$2" "$3"
    exit
fi
if [[ $# != 3 && $# != 4 ]]; then echo 'Usage: install-panel-certificate.sh DOMAIN EMAIL CERTIFICATE_NAME [WEBROOT]' >&2; exit 2; fi
domain=$1 email=$2 name=$3
[[ $domain =~ ^[A-Za-z0-9][A-Za-z0-9.-]+$ && $email == *@* && $name =~ ^wildcontrol-[A-Za-z0-9_-]+$ ]] || exit 2
lineage="/etc/letsencrypt/live/$name"
if [[ -e $lineage && ! -d $lineage ]]; then exit 2; fi
challenge=(--standalone)
if [[ -n ${4:-} ]]; then
    webroot=$(realpath -e -- "$4")
    [[ $4 == /* && $webroot != / && -d $webroot ]] || { echo 'ACME webroot must be an existing absolute directory' >&2; exit 2; }
    challenge=(--webroot -w "$webroot")
fi
certbot certonly "${challenge[@]}" --non-interactive --agree-tos --email "$email" \
    --cert-name "$name" --keep-until-expiring -d "$domain"
refresh "$domain" "$lineage"
destination=/usr/local/libexec/wildpaqet
if [[ -e $destination && ( ! -d $destination || -L $destination || $(stat -c '%u' -- "$destination") -ne 0 ) ]]; then exit 2; fi
install -d -m 0755 "$destination"
install -m 0755 "${BASH_SOURCE[0]}" "$destination/install-panel-certificate.sh"
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
hook=$(mktemp /etc/letsencrypt/renewal-hooks/deploy/.wildcontrol.XXXXXX)
trap 'rm -f -- "$hook"' EXIT
cat > "$hook" <<EOF
#!/usr/bin/env bash
set -euo pipefail
[[ \${RENEWED_LINEAGE:-} == '$lineage' ]] || exit 0
exec '$destination/install-panel-certificate.sh' --refresh '$domain' '$lineage'
EOF
chmod 0755 "$hook"
mv -f -- "$hook" "/etc/letsencrypt/renewal-hooks/deploy/50-$name"
systemctl enable --now certbot.timer
