#!/usr/bin/env bash
#
# Generates artifacts_certs_r5.zip for the algovoi-bubble provider.
#
# Contents (flat, DER, per the R5 format in readme.md):
#   ML-DSA-65  (2.16.840.1.101.3.4.3.18): self-signed TA + seed/expandedkey/both private keys
#   ML-KEM-768 (2.16.840.1.101.3.4.4.2):  EE cert signed by the ML-DSA-65 TA (same
#                                         security level), seed/expandedkey/both private
#                                         keys, one encap/decap pair
#
# Requires OpenSSL 3.5+ with ML-DSA/ML-KEM support.
set -euo pipefail
cd "$(dirname "$0")"

NAME=algovoi-bubble
MLDSA=ml-dsa-65
MLDSA_OID=2.16.840.1.101.3.4.3.18
MLKEM=ml-kem-768
MLKEM_OID=2.16.840.1.101.3.4.4.2

rm -rf work
mkdir work
cd work

#
# ML-DSA-65
#
openssl genpkey -algorithm "$MLDSA" -out mldsa.pem
openssl pkey -in mldsa.pem -outform DER \
    -provparam ml-dsa.output_formats=seed-only \
    -out "${NAME}-${MLDSA_OID}_seed_priv.der"
openssl pkey -in mldsa.pem -outform DER \
    -provparam ml-dsa.output_formats=priv-only \
    -out "${NAME}-${MLDSA_OID}_expandedkey_priv.der"
openssl pkey -in mldsa.pem -outform DER \
    -provparam ml-dsa.output_formats=seed-priv \
    -out "${NAME}-${MLDSA_OID}_both_priv.der"
openssl req -new -x509 -days 36524 -subj "/CN=AlgoVoi Bubble ML-DSA-65 TA" \
    -key mldsa.pem -out "${NAME}-${MLDSA_OID}_ta.der" \
    -addext "basicConstraints=critical,CA:true" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -outform DER

#
# ML-KEM-768
#
openssl genpkey -algorithm "$MLKEM" -out mlkem.pem
openssl pkey -in mlkem.pem -pubout -out mlkem-pub.pem
openssl pkey -in mlkem.pem -outform DER \
    -provparam ml-kem.output_formats=seed-only \
    -out "${NAME}-${MLKEM_OID}_seed_priv.der"
openssl pkey -in mlkem.pem -outform DER \
    -provparam ml-kem.output_formats=priv-only \
    -out "${NAME}-${MLKEM_OID}_expandedkey_priv.der"
openssl pkey -in mlkem.pem -outform DER \
    -provparam ml-kem.output_formats=seed-priv \
    -out "${NAME}-${MLKEM_OID}_both_priv.der"
openssl x509 -new -outform DER -out "${NAME}-${MLKEM_OID}_ee.der" \
    -CAform DER -CAkey mldsa.pem -CA "${NAME}-${MLDSA_OID}_ta.der" \
    -force_pubkey mlkem-pub.pem -days 36524 -subj / \
    -extfile <(
        printf "subjectKeyIdentifier=none\n"
        printf "subjectAltName=critical,DNS:algovoi-bubble.ee.example\n"
        printf "basicConstraints=critical,CA:false\n"
        printf "keyUsage=critical,keyEncipherment\n" )
SS_FILE="${NAME}-${MLKEM_OID}_ss.bin"
openssl pkeyutl -encap -inkey mlkem-pub.pem -pubin \
    -out "${NAME}-${MLKEM_OID}_ciphertext.bin" \
    -secret "$SS_FILE"

rm -f ../artifacts_certs_r5.zip
if command -v zip >/dev/null 2>&1; then
    zip -qq ../artifacts_certs_r5.zip $(ls *.der *.bin)
else
    python3 -m zipfile -c ../artifacts_certs_r5.zip $(ls *.der *.bin)
fi
cd ..
rm -rf work
echo "artifacts_certs_r5.zip written:"
if command -v unzip >/dev/null 2>&1; then
    unzip -l artifacts_certs_r5.zip
else
    echo "(unzip not available; listing skipped)"
fi