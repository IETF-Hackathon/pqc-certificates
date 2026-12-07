#!/usr/bin/env bash
# Verifies every self signed trust anchor and every ML-KEM end entity certificate against its
# issuing ML-DSA trust anchor, using the system openssl.
set -euo pipefail
cd "$(dirname "$0")"
D="$(mktemp -d)"
unzip -q -o artifacts_certs_r5.zip -d "$D"
cd "$D"
rc=0
for ta in *_ta.der; do
  if openssl verify -CAfile <(openssl x509 -in "$ta" -inform DER) <(openssl x509 -in "$ta" -inform DER) >/dev/null 2>&1; then
    echo "ok   $ta"
  else echo "FAIL $ta"; rc=1; fi
done
for ee in *_ee.der; do
  issuer=$(openssl x509 -in "$ee" -inform DER -noout -issuer 2>/dev/null)
  ta=""
  case "$issuer" in
    *ml-dsa-65*) ta=$(ls ml-dsa-65-*_ta.der);;
    *ml-dsa-87*) ta=$(ls ml-dsa-87-*_ta.der);;
  esac
  if [ -n "$ta" ] && openssl verify -partial_chain -CAfile <(openssl x509 -in "$ta" -inform DER) <(openssl x509 -in "$ee" -inform DER) >/dev/null 2>&1; then
    echo "ok   $ee (issuer $ta)"
  else echo "FAIL $ee"; rc=1; fi
done
exit $rc
