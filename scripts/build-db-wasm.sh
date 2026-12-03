#!/usr/bin/env bash
# Rebuild the Haystash DB bindings (packages/db/pkg) from crates/db-wasm.
# Needs: rustup target add wasm32-unknown-unknown && cargo install wasm-bindgen-cli --version 0.2.100
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
cargo build -p haystash-db-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target web --no-typescript --out-dir packages/db/pkg target/wasm32-unknown-unknown/release/haystash_db_wasm.wasm
ls -la packages/db/pkg
