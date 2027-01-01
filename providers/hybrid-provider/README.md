# hybrid-provider

[hybrid-provider](https://github.com/baentsch/hybrid-provider) is an OpenSSL 3+ provider that **combines** plain algorithms, traditional and post-quantum, into hybrid and composite ones. Among many other combinations, it serves the ones submitted here: the LAMPS composite ML-DSA (RFC 10073) and composite ML-KEM algorithms, and the composite FrodoKEM prototype OIDs. It builds them through the public EVP API from component algorithms that other providers implement. For this submission, those are OpenSSL's default provider and, for FrodoKEM, oqsprovider. A second run with ML-DSA from [mldsa-native-provider](https://github.com/baentsch/mldsa-native-provider) gave identical results in every row.

## Artifacts

`artifacts_certs_r5.zip` and `artifacts_cms_v3.zip` are written by hybrid-provider's [corpus tool](https://github.com/baentsch/hybrid-provider/blob/v0.1.0/test/pqc_corpus_interop.py), which also checks every artifact as it writes it.
- **KEM certificates** are signed by one of the composite trust anchors in the same zip, at the ML-DSA level of the KEM's NIST category: MLDSA65-ECDSA-P256 for ML-KEM-768 and FrodoKEM-976, MLDSA87-ECDSA-P384 for ML-KEM-1024 and FrodoKEM-1344. This departs from the corpus readme, which asks for an ML-DSA trust anchor of the equivalent level (a rule written for plain ML-KEM): here every artifact in the zip is a composition this provider performs.
- **CMS:** the trust anchor is ML-DSA-44.

## Results (compatMatrices, consumer `hybrid-provider`)

Produced by the same tool. Environment: OpenSSL 4.1.1; [hybrid-provider 0.1.0](https://github.com/baentsch/hybrid-provider/releases/tag/v0.1.0) (317d0ac); component providers: OpenSSL's default provider, and oqsprovider main a145b4e with liboqs 0.17.0, loaded only inside hybrid-provider. Each row ends in `zip_sha256`, the SHA-256 of the producer zip it was verified on.

- **Rows only for the OIDs this provider serves.** Each row is the result of a composition it performs.
  - Plain algorithms that a component provider serves directly get no row here: ML-DSA, ML-KEM and SLH-DSA from OpenSSL's default provider, or Falcon from oqsprovider. Those results belong to those providers.
  - The corpus already reports them through its OpenSSL and oqsprovider verifiers.
- **No row** means the check did not apply. **N** means it ran and failed.
- **KEM `cert` rows** follow the row's definition, the signature alone. They come from `openssl verify` under the trust anchors shipped in the same zip; an anchor that matches in only one of issuer name and key identifier is tried on the signature alone:
  - **Y** when it verifies;
  - **N** when OpenSSL reports the signature itself bad;
  - **no row** otherwise: no anchors shipped, or a verify error that says nothing about the signature, such as no shipped anchor matching the issuer the certificate names.
- **N on our OIDs** is a deliberate rejection of an encoding the specification forbids. Example: an ECDSA component public key that isn't an uncompressed point (RFC 10073 §4). Each such rule is listed under "Peer non-conformance" in the tool's [documentation](https://github.com/baentsch/hybrid-provider/blob/v0.1.0/docs/pqc-corpus-interop.md).
