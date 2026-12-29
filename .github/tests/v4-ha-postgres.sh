#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -eq 0 ]]; then
    echo 'Run the disposable PostgreSQL regression as an unprivileged user' >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
pg_bin=${PG_BIN:-$(pg_config --bindir)}
lab=$(mktemp -d)
cleanup() {
    if [[ -f $lab/data/postmaster.pid ]]; then
        "$pg_bin/pg_ctl" -D "$lab/data" -m immediate -w stop || true
    fi
    rm -rf -- "$lab"
}
trap cleanup EXIT
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
password=$(openssl rand -hex 24)
printf '%s\n' "$password" > "$lab/password"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' -keyout "$lab/server.key" -out "$lab/server.crt" >/dev/null 2>&1
"$pg_bin/initdb" -D "$lab/data" -U postgres --auth-local=trust --auth-host=scram-sha-256 --pwfile="$lab/password" --no-locale >/dev/null
"$pg_bin/pg_ctl" -D "$lab/data" -l "$lab/postgres.log" -w -o "-h 127.0.0.1 -p $port -k $lab -c ssl=on -c ssl_cert_file=$lab/server.crt -c ssl_key_file=$lab/server.key" start >/dev/null
"$pg_bin/psql" -h "$lab" -p "$port" -U postgres -d postgres -v ON_ERROR_STOP=1 -q <<SQL
CREATE ROLE wildcontrol LOGIN PASSWORD '$password';
CREATE DATABASE wildcontrol;
SQL
"$pg_bin/psql" -h "$lab" -p "$port" -U postgres -d wildcontrol -v ON_ERROR_STOP=1 -q -f "$repo/deploy/postgres/schema.sql"
"$pg_bin/psql" -h "$lab" -p "$port" -U postgres -d wildcontrol -v ON_ERROR_STOP=1 -q <<'SQL'
GRANT USAGE ON SCHEMA wildcontrol TO wildcontrol;
GRANT SELECT, INSERT, UPDATE ON wildcontrol.state TO wildcontrol;
SQL
cd "$repo/core"
WILD_V4_TEST_POSTGRES_DSN="postgres://wildcontrol:$password@127.0.0.1:$port/wildcontrol?sslmode=verify-full&sslrootcert=$lab/server.crt&target_session_attrs=read-write" \
    go test -race -count=1 -run '^TestSharedController(Replicas|PanelBackupRestore|TelegramLeadership)$' ./internal/control
