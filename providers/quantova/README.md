# Quantova

Post quantum X.509 interop artifacts for Quantova, produced by qtv-crypto, Quantova's from
scratch Rust implementation of the NIST post quantum standards (FIPS 203, 204 and 205), tested
against the NIST ACVP vectors. Source at https://github.com/Quantova/Q-Crypto

Every certificate is signed by qtv-crypto in pure mode with an empty context, so the signatures
are standards conformant and verify under an independent implementation.

## Algorithms

| Artifact | Algorithm | OID |
| --- | --- | --- |
| ml-dsa-65 trust anchor | ML-DSA-65 (FIPS 204) | 2.16.840.1.101.3.4.3.18 |
| ml-dsa-87 trust anchor | ML-DSA-87 (FIPS 204) | 2.16.840.1.101.3.4.3.19 |
| slh-dsa-shake-192s trust anchor | SLH-DSA-SHAKE-192s (FIPS 205) | 2.16.840.1.101.3.4.3.28 |
| ml-kem-768 end entity | ML-KEM-768 (FIPS 203), signed by the ML-DSA-65 trust anchor | 2.16.840.1.101.3.4.4.2 |
| ml-kem-1024 end entity | ML-KEM-1024 (FIPS 203), signed by the ML-DSA-87 trust anchor | 2.16.840.1.101.3.4.4.3 |

## Regenerating and checking

~~~
make generate   # builds the qtv-crypto signer and rewrites artifacts_certs_r5.zip
make verify     # verifies every trust anchor and end entity certificate with openssl
~~~

`lib/der.mjs` is the DER encoder from the noble-post-quantum provider in this repository, reused
under its Apache 2.0 license.
