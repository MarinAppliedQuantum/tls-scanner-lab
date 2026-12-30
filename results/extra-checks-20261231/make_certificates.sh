#!/bin/sh
# Test certificates for the extra checks. Run on the server with OpenSSL 3.5 or later.
# Usage: make_certificates.sh DIRECTORY   (needs a file "ext" with the subjectAltName there)
set -e
cd "$1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 5 -subj "/CN=TLS scanner test CA" 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 5 -extfile ext -out leaf.crt 2>/dev/null
cat leaf.crt ca.pem > leaf.pem
openssl req -x509 -newkey ml-dsa-87 -nodes -keyout mldsa-ca.key -out mldsa-ca.pem -days 5 -subj "/CN=TLS scanner test CA, ML-DSA-87" 2>/dev/null
openssl req -new -newkey ml-dsa-87 -nodes -keyout mldsa.key -out mldsa.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in mldsa.csr -CA mldsa-ca.pem -CAkey mldsa-ca.key -CAcreateserial -days 5 -extfile ext -out mldsa.crt 2>/dev/null
cat mldsa.crt mldsa-ca.pem > mldsa.pem
