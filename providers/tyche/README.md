# Tyche Institute

* Provider short name: `tyche`
* Company name: Tyche Institute (MTÜ Tyche Instituut, Tallinn, Estonia)
* Company website: https://tyche.institute
* Implementation: Open source, this directory (`tools/`)

## What the implementation is

Two independent verifiers run side by side; an artifact gets `Y` only when both agree.

1. [pyca/cryptography](https://github.com/pyca/cryptography) 49.0.0 (its wheel bundles OpenSSL 4.0.1): X.509 parsing,
   ML-DSA signature verification, loading of the seed private-key form.
2. `tools/mldsa_ref.py`: a plain-Python ML-DSA written from the text of FIPS 204 (key generation, signing,
   verification, all encodings), plus `tools/mldsa_keys.py` for the three private-key forms of RFC 9881
   (`seed`, `expandedKey`, `both`) and FIPS 204 `skEncode`/`skDecode`.

The pair comes from a verification test bench for a small on-orbit signing experiment; the plain-Python
reference exists so that a library's answer can be checked against the standard rather than against another library.

## Artifacts

`artifacts_certs_r5.zip`: self-signed trust anchors for ML-DSA-44, -65 and -87 (pure mode, no context),
valid 2026-12-03 to 2046-12-03, with all three private-key forms:

    ml-dsa-{44,65,87}-<oid>_ta.der
    ml-dsa-{44,65,87}-<oid>_seed_priv.der
    ml-dsa-{44,65,87}-<oid>_expandedkey_priv.der
    ml-dsa-{44,65,87}-<oid>_both_priv.der

Keys and certificates: pyca/cryptography (generator `tools/make_tyche_artifacts.py`). The expanded keys are
FIPS 204 `skEncode(KeyGen(seed))` from the same seed, produced by the plain-Python reference and checked against
the cryptography public key and by a sign/verify round trip across the two implementations.

## What each `type` means in our compat matrices

`tools/zoo.py` runs over every `providers/*/artifacts_certs_r5.zip` and writes one CSV per producer.

| type | `Y` means |
|---|---|
| `cert` | The signature algorithm is pure ML-DSA; the self-signature verifies with cryptography **and** with the reference (`M' = 0x00 ‖ 0x00 ‖ tbsCertificate`). |
| `seed` | `*_seed_priv.der` parses as RFC 9881 `seed [0] OCTET STRING (SIZE 32)`; `KeyGen(seed)` in the reference gives the certificate's public key; where cryptography loads the file, its public key matches too. |
| `expandedkey` | `*_expandedkey_priv.der` parses as RFC 9881 `expandedKey OCTET STRING`; `skDecode` recomputes `t = A·s1 + s2`, the derived public key equals the certificate's, `tr = H(pk, 64)` and `t0` match; a signature made with that key (reference) verifies against the certificate key (cryptography). |
| `both` | `*_both_priv.der` parses as the `SEQUENCE { seed, expandedKey }` form and both halves pass the two checks above. |
| `consistent` | `skEncode(KeyGen(seed)) == expandedKey` byte for byte (taken from the `both` file, or from the `seed` and `expandedkey` files when no `both` file exists). |

Not covered: hybrid artifacts (`catalyst_*`, `chameleon_*`, `composite_*`), HashML-DSA (OIDs .32–.34),
and the CMS zips.

## Run of 2026-12-03 (zoo at upstream commit 9504311)

21 producers with pure ML-DSA trust anchors, 61 anchors, all 61 `cert` = `Y` under both verifiers.
`N` rows and why:

* `botan`: `seed` files hold a bare 32-byte seed in the PKCS#8 `privateKey` OCTET STRING, without the
  RFC 9881 `[0]` tag. A strict RFC 9881 reader does not accept the file; the seed itself is fine.
* `seventhsense.ai`: all three private-key files hold a bare FIPS 204 expanded key (2560 / 4032 / 4896 bytes) in
  the PKCS#8 `privateKey` OCTET STRING, without the RFC 9881 wrapper, and the `seed` and `both` files carry no seed.
  So `seed`, `expandedkey`, `both` and `consistent` are `N` for a strict RFC 9881 reader.

Everything else that was present is `Y`, including the `consistent` check for every producer that ships both forms.
