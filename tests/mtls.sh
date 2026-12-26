#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A client certificate from request to login, over software keys: septpm-cert, the PKCS#11 module
# and NSS (what Chrome and Firefox use) with openssl as CA and server. Needs openssl and libnss3-tools.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --quiet --target-dir target/software --features sep-key/software
bin=$PWD/target/software/debug
tmp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
export HOME=$tmp PATH=$tmp:$PATH
certs=$HOME/.local/share/septpm db=sql:$tmp/nssdb port=${PORT:-14433}
printf '#!/bin/sh\nexec "$@"\n' > "$tmp/sudo" && chmod +x "$tmp/sudo" # software keys need no root

ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 "$@" 2>/dev/null; }
ca -subj /CN=test-ca -keyout "$tmp/ca.key" -out "$tmp/ca.crt"
ca -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout "$tmp/server.key" -out "$tmp/server.crt"

"$bin/septpm-cert" work "Test Client" > "$tmp/work.csr"
openssl req -in "$tmp/work.csr" -noout -verify
openssl x509 -req -in "$tmp/work.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -days 1 -out "$certs/work.crt" 2>/dev/null
[ "$(stat -c %a "$certs/work.key")" = 600 ]
! "$bin/septpm-cert" work 2>/dev/null || { echo "a key was overwritten"; exit 1; }

mkdir "$tmp/nssdb"
certutil -N -d "$db" --empty-password
modutil -force -dbdir "$db" -add septpm -libfile "$bin/libseptpm_pkcs11.so" >/dev/null 2>&1
certutil -L -d "$db" -h all

openssl s_server -accept "$port" -cert "$tmp/server.crt" -key "$tmp/server.key" -CAfile "$tmp/ca.crt" \
    -Verify 1 -verify_return_error -www >"$tmp/server.log" 2>&1 &
sleep 1
for tls in tls1.2 tls1.3; do
    printf 'GET / HTTP/1.0\r\n\r\n' |
        timeout 5 tstclnt -h localhost -p "$port" -d "$db" -n "Secure Enclave:work" -o -V "$tls:$tls" >"$tmp/$tls" 2>&1 || true
    grep -q 'BEGIN CERTIFICATE' "$tmp/$tls" || { cat "$tmp/$tls" "$tmp/server.log"; exit 1; }
    echo "$tls: logged in"
done
