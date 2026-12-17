# algovoi-bubble

AlgoVoi Bubble PQC artifacts in the R5 certificates format.

## Contents

`artifacts_certs_r5.zip` (flat, DER):

| File | Description |
|---|---|
| `algovoi-bubble-2.16.840.1.101.3.4.3.18_ta.der` | ML-DSA-65 self-signed trust anchor (FIPS 204) |
| `algovoi-bubble-2.16.840.1.101.3.4.3.18_seed_priv.der` | ML-DSA-65 private key, seed form |
| `algovoi-bubble-2.16.840.1.101.3.4.3.18_expandedkey_priv.der` | ML-DSA-65 private key, expanded form |
| `algovoi-bubble-2.16.840.1.101.3.4.3.18_both_priv.der` | ML-DSA-65 private key, seed+expanded form |
| `algovoi-bubble-2.16.840.1.101.3.4.4.2_ee.der` | ML-KEM-768 end-entity certificate (FIPS 203), signed by the ML-DSA-65 TA |
| `algovoi-bubble-2.16.840.1.101.3.4.4.2_seed_priv.der` | ML-KEM-768 private key, seed form |
| `algovoi-bubble-2.16.840.1.101.3.4.4.2_expandedkey_priv.der` | ML-KEM-768 private key, expanded form |
| `algovoi-bubble-2.16.840.1.101.3.4.4.2_both_priv.der` | ML-KEM-768 private key, seed+expanded form |
| `algovoi-bubble-2.16.840.1.101.3.4.4.2_ciphertext.bin` | ML-KEM-768 encapsulated key |
| `algovoi-bubble-2.16.840.1.101.3.4.4.2_ss.bin` | ML-KEM-768 shared secret |

The ML-KEM-768 EE certificate is signed by the ML-DSA-65 trust anchor, the same-security-level pairing required by the R5 format. Certificates carry a 100-year validity.

## Generation

`./gen.sh` regenerates `artifacts_certs_r5.zip` with OpenSSL 3.5+ (`ml-dsa-65`, `ml-kem-768`; private keys in the three CHOICE forms via the `output_formats` provparam).

## Verification

`./check.sh` unzips the artifacts and runs the sign/verify, key/cert consistency and KEM decap checks with OpenSSL. The project's own verifier (`src/test_certs_r5_openssl.sh`) applies the same checks against the zip.

## Provider

AlgoVoi Bubble: https://github.com/chopmob-cloud/algovoi-bubble

Contact: Chris Hopley