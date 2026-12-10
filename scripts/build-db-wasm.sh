#!/usr/bin/env bash
# Rebuild the Haystash DB bindings (packages/db/pkg) from crates/db-wasm.
# Needs: rustup target add wasm32-unknown-unknown && cargo install wasm-bindgen-cli --version 0.2.100
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
# Keep machine-specific paths out of the binary, so a rebuild on another machine with the same
# toolchain produces the same bytes (CI checks that the committed pkg/ is fresh).
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(pwd)=/src --remap-path-prefix=$(rustc --print sysroot)=/rustc"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo build -p haystash-db-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target web --no-typescript --out-dir packages/db/pkg target/wasm32-unknown-unknown/release/haystash_db_wasm.wasm
node scripts/sdk-fingerprints.mjs
ls -la packages/db/pkg
