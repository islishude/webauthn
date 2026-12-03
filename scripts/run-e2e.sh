#!/bin/sh
set -eu

ca_root=$(mkcert -CAROOT)
export NODE_EXTRA_CA_CERTS="$ca_root/rootCA.pem"

if [ -n "${E2E_CHROMIUM_HOME:-}" ]; then
    nss_db="$E2E_CHROMIUM_HOME/.local/share/pki/nssdb"
    mkdir -p "$nss_db"
    certutil -N --empty-password -d "sql:$nss_db"
    certutil -A -d "sql:$nss_db" -n "WebAuthn E2E CA" -t 'C,,' -i "$NODE_EXTRA_CA_CERTS"
fi

exec playwright test "$@"
