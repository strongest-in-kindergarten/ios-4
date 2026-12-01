#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Local-test-only fixture CA and private key are public. Never use them for production.
# Create a fresh 90-day leaf: Apple TLS policy can reject very long-lived server
# certificates even when the root is explicitly trusted. The root stays stable so
# only its certificate (not any private key) is packaged into the simulator tests.
mkdir -p TestSupport/generated
openssl req -new -newkey rsa:2048 -nodes \
  -keyout TestSupport/generated/server-key.pem -out TestSupport/generated/server.csr \
  -subj '/CN=rayfinder-test.invalid' >/dev/null 2>&1
cat > TestSupport/generated/leaf.cnf <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:rayfinder-test.invalid
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT
openssl x509 -req -in TestSupport/generated/server.csr -CA TestSupport/test-ca.pem \
  -CAkey TestSupport/test-ca-key.pem -set_serial 1 -days 90 -sha256 \
  -extfile TestSupport/generated/leaf.cnf -out TestSupport/generated/server-cert.pem >/dev/null 2>&1
openssl verify -CAfile TestSupport/test-ca.pem TestSupport/generated/server-cert.pem
