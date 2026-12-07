#!/usr/bin/env bash
# Rebuilds artifacts_certs_r5.zip. The certificates are signed by qtv-crypto, Quantova's
# from scratch Rust implementation of the NIST post quantum standards, in pure mode with an
# empty context. The DER encoder in lib/der.mjs is the IETF noble-post-quantum helper (Apache 2.0).
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --manifest-path signer/Cargo.toml
OUT="$(mktemp -d)"
node bin/gen.mjs "$OUT"
ZIP="$(pwd)/artifacts_certs_r5.zip"
rm -f "$ZIP"
( cd "$OUT" && zip -X -j -q -D "$ZIP" ./*.der )
echo "wrote $ZIP"
