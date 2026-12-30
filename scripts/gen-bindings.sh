#!/usr/bin/env bash
# Generates UniFFI bindings from the host build of the core.
# Usage: scripts/gen-bindings.sh <swift|python|kotlin> <output-dir>
set -euo pipefail
cd "$(dirname "$0")/.."

lang="${1:?language missing}"
out="${2:?output directory missing}"

cargo build -p ipgphone-core
case "$(uname -s)" in
  Darwin) lib=target/debug/libipgphone_core.dylib ;;
  *) lib=target/debug/libipgphone_core.so ;;
esac
cargo run -q -p uniffi-bindgen -- generate --library "$lib" --language "$lang" --out-dir "$out"
