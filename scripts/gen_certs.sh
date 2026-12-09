#!/usr/bin/env bash
set -euo pipefail

mkdir -p certs
cd certs

echo "[1/3] Generating Internal CA..."
openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 \
  -subj "/CN=Hardware-KMS-Internal-CA" -out ca.crt

echo "[2/3] Generating KMS Server Certificate (SAN: kms.local, localhost, 127.0.0.1)..."
openssl genrsa -out server.key 2048
openssl req -new -key server.key -subj "/CN=kms.local" -out server.csr
cat > server_ext.cnf <<EOF
subjectAltName=DNS:kms.local,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256 -extfile server_ext.cnf

echo "[3/3] Generating App Server Client Certificate (CN=app-server-01)..."
openssl genrsa -out client.key 2048
openssl req -new -key client.key -subj "/CN=app-server-01" -out client.csr
cat > client_ext.cnf <<EOF
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 365 -sha256 -extfile client_ext.cnf

rm -f server.csr client.csr server_ext.cnf client_ext.cnf ca.srl
echo "Done! Certificates generated in ./certs/"
ls -la
