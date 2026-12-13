# algovoi-bubble — IETF Hackathon PQC Certificates Artifact

**Provider:** algovoi-bubble (chopmob-cloud)  
**Version:** 0.3.0  
**Contact:** Chris Hopley <chris@algovoi.co.uk>  
**Repository:** https://github.com/chopmob-cloud/algovoi-bubble  
**License:** Apache-2.0

## What This Package Contains

- `artifacts/vectors/` — 86 frozen conformance vectors (11 families, RFC 8785 canonical JSON)
- `artifacts/kat/` — 7 NIST CAVP KAT families + documented unreachable cases
- `artifacts/compatMatrix.csv` — Interop compatibility matrix (auto-generated)
- `provider-info.json` — Provider metadata

## Quick Validation

```bash
# Install
pip install git+https://github.com/chopmob-cloud/algovoi-bubble@v0.3.0

# Run conformance vectors (86/86)
python -m bubble_conform --vectors-dir artifacts/vectors/

# Run KAT families (7/7)
python -m bubble_kat --kat-dir artifacts/kat/

# Run mutation harness (42 mutants)
python mutation_harness.py

# Run demo (174/174: 4 testnets + 5 mainnets + 116 habitats)
python examples/four_testnet_demos.py
```

## Clean-Room Reproducibility

Primary evidence: `evidence/cleanroom-public-20261207.txt` (VM2, python:3.12-slim, Python 3.12.16, cryptography 50.0.1)  
Bench evidence: `evidence/bench-era-vs-key-20261208.json` (VM 101, Python 3.12.3, cryptography 51.0.1)

## CI Validation

GitHub Actions runs full suite on every push: `.github/workflows/ci.yml`

## Not Included (Private Estate)

Sealing, envelope, custody, rotation, and pack modules are in the private tree and not shipped. The public edition covers composition, era management, migration, shredding, SCITT binding, chain context, and their test artefacts.