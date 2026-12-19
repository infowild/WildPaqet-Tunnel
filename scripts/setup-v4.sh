#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! command -v python3 >/dev/null; then
    dependencies=false
    for argument in "$@"; do
        if [[ $argument == --dependencies ]]; then dependencies=true; fi
    done
    if [[ ${1:-} == apply && $EUID -eq 0 ]] && "$dependencies" && command -v apt-get >/dev/null; then
        apt_options=(-o Acquire::Retries=1 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)
        apt-get update "${apt_options[@]}"
        DEBIAN_FRONTEND=noninteractive apt-get install "${apt_options[@]}" -y --no-install-recommends python3
    else
        echo 'Python 3 is required. On the target, use apply --dependencies to install it automatically.' >&2
        exit 2
    fi
fi
exec python3 "$here/setup-v4.py" "$@"
