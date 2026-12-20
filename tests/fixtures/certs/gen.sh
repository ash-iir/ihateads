#!/bin/sh
# Regenerates the throwaway test certificates for src/certparse.rs (needs OpenSSL 3 with the
# legacy provider). The keys are never kept. After a run, update the expected hashes,
# dates and fingerprints in the tests (`openssl x509 -noout -subject_hash_old -enddate`).
# The public roots (isrg_root_x1.pem, digicert_global_root_g2.pem, globalsign_root_ca.pem)
# are copies of the Mozilla roots and are not regenerated.
set -e
cd "$(dirname "$0")"
K="$(mktemp -d)"
trap 'rm -rf "$K"' EXIT
L="-provider legacy -provider default"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$K/ca1.key" -out ca1.pem -days 3650 \
    -subj "/C=US/O=IHateAds Test/CN=IHateAds Test Root A" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$K/ca2.key" -out ca2.pem -days 3650 -utf8 \
    -subj "/O=IHateAds Test/OU=Lab/CN=IHateAds Test Root B $(printf '\303\251')" -addext "basicConstraints=critical,CA:TRUE"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$K/leaf.key" -out "$K/leaf.csr" -subj "/CN=leaf.ihateads.test"
printf 'basicConstraints=critical,CA:FALSE\n' > "$K/leaf.ext"
openssl x509 -req -in "$K/leaf.csr" -CA ca1.pem -CAkey "$K/ca1.key" -CAserial "$K/ca1.srl" -CAcreateserial -days 365 -out leaf.pem -extfile "$K/leaf.ext"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$K/ss.key" -out selfsigned_notca.pem -days 3650 \
    -subj "/CN=IHateAds Test Self-Signed" -addext "basicConstraints=critical,CA:FALSE"
openssl req -new -key "$K/ss.key" -out "$K/v1.csr" -subj "/CN=IHateAds Test V1 Root"
openssl x509 -req -in "$K/v1.csr" -key "$K/ss.key" -days 3650 -out v1_root.pem
openssl x509 -in ca1.pem -outform DER -out ca1.der
cat ca1.pem ca2.pem leaf.pem > bundle.pem
( openssl x509 -in ca2.pem; openssl x509 -in ca2.pem -noout -text ) > android_hashed.0
openssl x509 -in ca1.pem -addtrust serverAuth -trustout -out trusted.pem
openssl crl2pkcs7 -nocrl -certfile bundle.pem -out bundle.p7b
openssl crl2pkcs7 -nocrl -certfile bundle.pem -outform DER -out bundle_der.p7c
openssl pkcs12 -export -inkey "$K/leaf.key" -in leaf.pem -certfile ca1.pem -passout pass:test123 -out modern_aes256.p12
openssl pkcs12 -export -legacy -inkey "$K/leaf.key" -in leaf.pem -certfile ca1.pem -passout pass:test123 -out legacy_rc2.p12
openssl pkcs12 -export $L -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -inkey "$K/leaf.key" -in leaf.pem \
    -certfile ca1.pem -passout pass:test123 -out des3.pfx
openssl pkcs12 -export $L -certpbe PBE-SHA1-RC2-128 -keypbe PBE-SHA1-2DES -inkey "$K/leaf.key" -in leaf.pem \
    -certfile ca1.pem -passout pass:test123 -out rc2_128_2des.p12
openssl pkcs12 -export -certpbe AES-128-CBC -macalg sha1 -inkey "$K/leaf.key" -in leaf.pem -certfile ca2.pem -passout pass: -out nopass_aes128.p12
openssl pkcs12 -export -certpbe NONE -keypbe NONE -nomac -inkey "$K/leaf.key" -in leaf.pem -certfile ca2.pem -passout pass: -out plain.p12
openssl x509 -in ca1.pem -outform DER | base64 -w0 > ca1.b64
echo >> ca1.b64
openssl x509 -in ca2.pem -outform DER | base64 -w 76 > ca2_wrapped.b64
printf 'this is not a certificate\n' > invalid.txt
chmod 0644 ./*
