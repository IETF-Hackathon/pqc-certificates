#!/usr/bin/env bash
#
# Verifies the algovoi-bubble R5 artifacts with OpenSSL 3.5+.
# Usage: ./check.sh [<dir-containing-artifacts_certs_r5.zip>]
#
# Runs the same checks the project's OpenSSL verifier applies:
# TA self-signature, sign/verify and key/cert consistency for each
# private key CHOICE form, and KEM decap against the published pair.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
target=${1:-$here}
[ -d "$target" ] || target=$(dirname "$target")
zip="$target/artifacts_certs_r5.zip"
[ -f "$zip" ] || { echo "check.sh: no such zip: $zip" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -q -o "$zip" -d "$work"
cd "$work"

NAME=algovoi-bubble
MLDSA_OID=2.16.840.1.101.3.4.3.18
MLKEM_OID=2.16.840.1.101.3.4.4.2
fails=0

run() {
    local label=$1
    shift
    if bash -c "$*" >/dev/null 2>&1; then
        echo "Y  $label"
    else
        echo "N  $label"
        fails=$((fails + 1))
    fi
}

echo "This is a test of signature data" > plaintext.txt

#
# ML-DSA-65
#
run "mldsa-65 ta cert self-signed" \
    "openssl verify -no_check_time -check_ss_sig -CAfile '${NAME}-${MLDSA_OID}_ta.der' '${NAME}-${MLDSA_OID}_ta.der'"
openssl x509 -in "${NAME}-${MLDSA_OID}_ta.der" -inform DER -pubkey -nocert -out ta-pub.pem

for type in seed expandedkey both; do
    case $type in
        seed) fmt=seed-only ;;
        expandedkey) fmt=priv-only ;;
        both) fmt=seed-priv ;;
    esac
    priv="${NAME}-${MLDSA_OID}_${type}_priv.der"
    run "mldsa-65 ${type} sign+verify" \
        "openssl pkeyutl -provparam ml-dsa.input_formats=${fmt} -sign -inkey '${priv}' -keyform DER -rawin -in plaintext.txt -out sig.bin && openssl pkeyutl -verify -inkey ta-pub.pem -pubin -rawin -sigfile sig.bin -in plaintext.txt"
    run "mldsa-65 ${type} key/cert consistency" \
        "openssl pkey -provparam ml-dsa.input_formats=${fmt} -in '${priv}' -inform DER -pubout -out pub1.pem && diff pub1.pem ta-pub.pem"
done

#
# ML-KEM-768
#
run "mlkem-768 ee cert well-formed" \
    "openssl x509 -in '${NAME}-${MLKEM_OID}_ee.der' -inform DER -text -noout"
run "mlkem-768 ee cert signed by ta" \
    "openssl verify -no_check_time -CAfile '${NAME}-${MLDSA_OID}_ta.der' '${NAME}-${MLKEM_OID}_ee.der'"
openssl x509 -in "${NAME}-${MLKEM_OID}_ee.der" -inform DER -pubkey -noout -out ee-pub.pem
EE_SS="ee-encap-ss.bin"
run "mlkem-768 ee encap" \
    "openssl pkeyutl -encap -inkey ee-pub.pem -pubin -secret \"$EE_SS\" -out ee-ct.bin"

for type in seed expandedkey both; do
    case $type in
        seed) fmt=seed-only ;;
        expandedkey) fmt=priv-only ;;
        both) fmt=seed-priv ;;
    esac
    priv="${NAME}-${MLKEM_OID}_${type}_priv.der"
    MY_SS=ss-out.bin
    SS_PUB="${NAME}-${MLKEM_OID}_ss.bin"
    run "mlkem-768 ${type} decap matches published ss" \
        "openssl pkeyutl -provparam ml-kem.input_formats=${fmt} -decap -inkey '${priv}' -keyform DER -secret \"$MY_SS\" -in '${NAME}-${MLKEM_OID}_ciphertext.bin' && diff \"$MY_SS\" \"$SS_PUB\""
    run "mlkem-768 ${type} key/cert consistency" \
        "openssl pkey -provparam ml-kem.input_formats=${fmt} -in '${priv}' -inform DER -pubout -out pub1.pem && diff pub1.pem ee-pub.pem"
done

if [ $fails -ne 0 ]; then
    echo "FAILED: $fails check(s) did not pass" >&2
    exit 1
fi
echo "All checks passed."