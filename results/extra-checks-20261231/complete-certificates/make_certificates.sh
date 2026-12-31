#!/bin/sh
# Test certificates with the keyUsage extension. Run on the server with OpenSSL 3.5 or later.
set -e
mkdir -p /opt/pqlab2; cd /opt/pqlab2
cat > ca.cnf <<'E'
[req]
distinguished_name=dn
[dn]
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
E
cat > leaf.ext <<'E'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
E
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 5 -subj "/CN=TLS scanner test CA 2" -config ca.cnf -extensions v3_ca 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=localhost" -config ca.cnf 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 5 -extfile leaf.ext -out leaf.crt 2>/dev/null
cat leaf.crt ca.pem > leaf.pem
openssl req -x509 -newkey ml-dsa-87 -nodes -keyout mldsa-ca.key -out mldsa-ca.pem -days 5 -subj "/CN=TLS scanner test CA 2, ML-DSA-87" -config ca.cnf -extensions v3_ca 2>/dev/null
openssl req -new -newkey ml-dsa-87 -nodes -keyout mldsa.key -out mldsa.csr -subj "/CN=localhost" -config ca.cnf 2>/dev/null
openssl x509 -req -in mldsa.csr -CA mldsa-ca.pem -CAkey mldsa-ca.key -CAcreateserial -days 5 -extfile leaf.ext -out mldsa.crt 2>/dev/null
cat mldsa.crt mldsa-ca.pem > mldsa.pem
