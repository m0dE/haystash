#!/usr/bin/env bash
# Rebuild the browser bindings (packages/haystash-js/pkg) from crates/wasm.
# Needs: rustup target add wasm32-unknown-unknown && cargo install wasm-bindgen-cli --version 0.2.100
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
cargo build -p haystash-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target web --no-typescript --out-dir packages/haystash-js/pkg target/wasm32-unknown-unknown/release/haystash_wasm.wasm
ls -la packages/haystash-js/pkg
