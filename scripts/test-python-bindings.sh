#!/usr/bin/env bash
# Generates Python bindings and runs the end-to-end test against them.
set -euo pipefail
cd "$(dirname "$0")/.."

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT

scripts/gen-bindings.sh python "$out"
cp target/debug/libipgphone_core.so "$out/" 2>/dev/null || cp target/debug/libipgphone_core.dylib "$out/"
python3 tests/python/test_bindings.py "$out"
