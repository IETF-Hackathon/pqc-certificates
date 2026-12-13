#!/bin/bash
# check.sh - Verify algovoi-bubble artifacts
set -euo pipefail
cd "$(dirname "$0")/../algovoi-bubble"

# Extract and validate
unzip -o artifacts.zip -d artifacts_extracted

# Run conformance check (requires Python + cryptography)
cd artifacts_extracted
python -m bubble_conform --vectors-dir artifacts/vectors/ || exit 1
python -m bubble_kat --kat-dir artifacts/kat/ || exit 1

echo "All checks passed"