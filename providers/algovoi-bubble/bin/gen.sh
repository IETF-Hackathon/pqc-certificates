#!/bin/bash
# gen.sh - Generate algovoi-bubble artifacts
set -euo pipefail
cd "$(dirname "$0")/../algovoi-bubble"
# Artifact is pre-generated; just ensure it exists
if [ ! -f artifacts.zip ]; then
    echo "artifacts.zip not found — place it here manually or generate via CI"
    exit 1
fi
echo "Artifacts ready at $(pwd)/artifacts.zip"