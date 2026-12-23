#!/usr/bin/env bash
# Runs the Swift tests in ios/iPGPhoneTests without Xcode, on Linux or macOS.
#
# The logic in ios/iPGPhone/Logic (card session, key store, messages) has no dependency on
# SwiftUI, YubiKit or CoreNFC. Here it is combined with the UniFFI bindings into a SwiftPM
# package in target/swift-test and tested against the host build of the Rust core. The UI in
# ios/iPGPhone/UI is not compiled here; that requires Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."

root="$PWD"
pkg="$root/target/swift-test"
rm -rf "$pkg/Sources" "$pkg/Tests"
mkdir -p "$pkg/Sources/ipgphone_coreFFI" "$pkg/Sources/iPGPhone" "$pkg/Tests/iPGPhoneTests"

gen="$(mktemp -d)"
trap 'rm -rf "$gen"' EXIT
scripts/gen-bindings.sh swift "$gen"

cp "$gen/ipgphone_coreFFI.h" "$pkg/Sources/ipgphone_coreFFI/"
cat > "$pkg/Sources/ipgphone_coreFFI/module.modulemap" <<'EOF'
module ipgphone_coreFFI {
    header "ipgphone_coreFFI.h"
    link "ipgphone_core"
    export *
}
EOF
cp "$gen/ipgphone_core.swift" ios/iPGPhone/Logic/*.swift "$pkg/Sources/iPGPhone/"
cp ios/iPGPhoneTests/*.swift "$pkg/Tests/iPGPhoneTests/"

cat > "$pkg/Package.swift" <<'EOF'
// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "iPGPhone",
    platforms: [.macOS(.v13)],
    targets: [
        .systemLibrary(name: "ipgphone_coreFFI"),
        .target(name: "iPGPhone", dependencies: ["ipgphone_coreFFI"]),
        .testTarget(name: "iPGPhoneTests", dependencies: ["iPGPhone"]),
    ]
)
EOF

export IPGPHONE_FIXTURES="$root/core/tests/fixtures/gnupg"
export LD_LIBRARY_PATH="$root/target/debug${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$root/target/debug${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
swift test --package-path "$pkg" \
  -Xlinker "-L$root/target/debug" -Xlinker -rpath -Xlinker "$root/target/debug" "$@"
