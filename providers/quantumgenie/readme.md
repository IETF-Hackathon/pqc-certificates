# QuantumGenie

Certificate artifacts produced through the issuance path of the QuantumGenie CipherNova lab certificate authority, which drives OpenSSL 3.6.4.

## artifacts_certs_r5.zip

- ML-DSA-44, ML-DSA-65 and ML-DSA-87 self-signed trust anchors (`*_ta.der`), with each private key in the seed, expanded and both formats.
- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 end-entity certificates (`*_ee.der`), each signed by the ML-DSA trust anchor of the same security level, with each private key in the seed, expanded and both formats, plus a ciphertext and shared secret for decapsulation tests.
- Certificates are valid for 100 years so that expiry does not affect testing.

`gen.sh` regenerates the zip with OpenSSL 3.5 or 3.6. It is adapted from `providers/ossl35/gen.sh`.

## Self-check

Running `providers/ossl35/check_certs.sh` on this zip with OpenSSL 3.6.4 returns `Y` for all 30 results: certificate, consistency, and seed, expanded and both private key checks for all six OIDs.

Contact: Srijan Dhare (GitHub @srd1).
