#! /usr/bin/env bash
# Generates artifacts_certs_r5.zip for QuantumGenie: ML-DSA-44/65/87 self-signed trust anchors and
# ML-KEM-512/768/1024 end-entity certificates, each signed by the ML-DSA trust anchor of the same
# security level. Uses the OpenSSL toolchain that the QuantumGenie CipherNova lab CA uses for
# certificate issuance. Adapted from providers/ossl35/gen.sh.
set -euo pipefail
case $(openssl version -v) in
"OpenSSL 3".[56].*) : ;;
*) printf 'Requires OpenSSL 3.5 or 3.6\n' >&2; exit 1;;
esac
out="$(pwd)/artifacts_certs_r5.zip"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
dsa_levels=(44 65 87); dsa_oids=(17 18 19)
kem_levels=(512 768 1024); kem_oids=(1 2 3)
for i in 0 1 2; do
    dsa="ml-dsa-${dsa_levels[$i]}"; dsa_der="${dsa}-2.16.840.1.101.3.4.3.${dsa_oids[$i]}"
    DSA=$(printf %s "$dsa" | tr a-z A-Z)
    openssl genpkey -algorithm "$dsa" -out "$dsa.pem"
    for f in seed-only:seed priv-only:expandedkey seed-priv:both; do
        openssl pkey -in "$dsa.pem" -outform DER -provparam "ml-dsa.output_formats=${f%%:*}" -out "${dsa_der}_${f##*:}_priv.der"
    done
    openssl req -new -x509 -days 36524 -outform DER -out "${dsa_der}_ta.der" -key "$dsa.pem" \
        -subj "/O=QuantumGenie/CN=QuantumGenie CipherNova Lab ${DSA} Root" \
        -addext "basicConstraints=critical,CA:true" -addext "keyUsage=critical,keyCertSign,cRLSign"
    kem="ml-kem-${kem_levels[$i]}"; kem_der="${kem}-2.16.840.1.101.3.4.4.${kem_oids[$i]}"
    KEM=$(printf %s "$kem" | tr a-z A-Z)
    openssl genpkey -algorithm "$kem" -out "$kem.pem"
    openssl pkey -in "$kem.pem" -pubout -out "$kem-pub.pem"
    for f in seed-only:seed priv-only:expandedkey seed-priv:both; do
        openssl pkey -in "$kem.pem" -outform DER -provparam "ml-kem.output_formats=${f%%:*}" -out "${kem_der}_${f##*:}_priv.der"
    done
    openssl x509 -new -outform DER -out "${kem_der}_ee.der" -CAform DER -CA "${dsa_der}_ta.der" -CAkey "$dsa.pem" \
        -force_pubkey "$kem-pub.pem" -days 36524 -subj "/O=QuantumGenie/CN=QuantumGenie CipherNova Lab ${KEM}" \
        -extfile <(printf "subjectAltName=DNS:%s.ee.example\nbasicConstraints=critical,CA:false\nkeyUsage=critical,keyEncipherment\n" "$kem")
    openssl pkeyutl -encap -inkey "$kem-pub.pem" -out "${kem_der}_ciphertext.bin" -secret "${kem_der}_ss.bin"
done
rm -f "$out"
zip -qq "$out" *.der *.bin
