#!/usr/bin/env bash
# Builds ios/PGPhoneCoreFFI.xcframework and the Swift bindings. Requires macOS with Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."

[[ "$(uname -s)" == Darwin ]] || { echo "requires macOS with Xcode" >&2; exit 1; }

# Use the default installation if xcode-select points to the Command Line Tools.
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]] &&
   ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

targets=(aarch64-apple-ios aarch64-apple-ios-sim)
out=ios
gen="$out/Generated"
headers="$(mktemp -d)"
trap 'rm -rf "$headers"' EXIT

args=()
for target in "${targets[@]}"; do
  rustup target add "$target" >/dev/null
  cargo rustc --locked -p pgphone-core --lib --release --target "$target" --crate-type staticlib
  args+=(-library "target/$target/release/libpgphone_core.a" -headers "$headers")
done

rm -rf "$gen" "$out/PGPhoneCoreFFI.xcframework"
mkdir -p "$gen"
scripts/gen-bindings.sh swift "$gen"

# Xcode requires the module map to be named module.modulemap.
cp "$gen/pgphone_coreFFI.h" "$headers/"
cp "$gen/pgphone_coreFFI.modulemap" "$headers/module.modulemap"

xcodebuild -create-xcframework "${args[@]}" -output "$out/PGPhoneCoreFFI.xcframework"
echo "done: $out/PGPhoneCoreFFI.xcframework and $gen/pgphone_core.swift"
