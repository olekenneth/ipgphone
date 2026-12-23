#!/usr/bin/env bash
# Builds the core as a static library for macOS, on Apple silicon and Intel. Also works on Linux,
# since a static library does not need Apple's linker. (cdylib is skipped for the same reason.)
set -euo pipefail
cd "$(dirname "$0")/.."

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  rustup target add "$target" >/dev/null
  cargo rustc -p ipgphone-core --lib --release --target "$target" --crate-type staticlib
  ls -l "target/$target/release/libipgphone_core.a"
done
