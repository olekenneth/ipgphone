#!/usr/bin/env bash
# Builds ios/iPGPhoneCoreFFI.xcframework (iOS, the iOS simulator and macOS) and the Swift bindings.
# Requires macOS with Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."

[[ "$(uname -s)" == Darwin ]] || { echo "requires macOS with Xcode" >&2; exit 1; }

# Use the default installation if xcode-select points to the Command Line Tools.
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]] &&
   ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

out=ios
gen="$out/Generated"
headers="$(mktemp -d)"
universal="$(mktemp -d)"
trap 'rm -rf "$headers" "$universal"' EXIT

build() {
  rustup target add "$1" >/dev/null
  cargo rustc --locked -p ipgphone-core --lib --release --target "$1" --crate-type staticlib
}

args=()
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
  build "$target"
  args+=(-library "target/$target/release/libipgphone_core.a" -headers "$headers")
done

# macOS: one slice for both architectures, as an xcframework has one library per platform.
mac_targets=(aarch64-apple-darwin x86_64-apple-darwin)
mac_libs=()
for target in "${mac_targets[@]}"; do
  build "$target"
  mac_libs+=("target/$target/release/libipgphone_core.a")
done
lipo -create "${mac_libs[@]}" -output "$universal/libipgphone_core.a"
args+=(-library "$universal/libipgphone_core.a" -headers "$headers")

rm -rf "$gen" "$out/iPGPhoneCoreFFI.xcframework"
mkdir -p "$gen"
scripts/gen-bindings.sh swift "$gen"

# Xcode requires the module map to be named module.modulemap.
cp "$gen/ipgphone_coreFFI.h" "$headers/"
cp "$gen/ipgphone_coreFFI.modulemap" "$headers/module.modulemap"

xcodebuild -create-xcframework "${args[@]}" -output "$out/iPGPhoneCoreFFI.xcframework"
echo "done: $out/iPGPhoneCoreFFI.xcframework and $gen/ipgphone_core.swift"
