#!/usr/bin/env bash
# Runs the Swift tests in ios/PGPhoneTests without Xcode, on Linux or macOS.
#
# The logic in ios/PGPhone/Logic (card session, key store, messages) has no dependency on
# SwiftUI, YubiKit or CoreNFC. Here it is combined with the UniFFI bindings into a SwiftPM
# package in target/swift-test and tested against the host build of the Rust core. The UI in
# ios/PGPhone/UI is not compiled here; that requires Xcode.
set -euo pipefail
cd "$(dirname "$0")/.."

root="$PWD"
pkg="$root/target/swift-test"
rm -rf "$pkg/Sources" "$pkg/Tests"
mkdir -p "$pkg/Sources/pgphone_coreFFI" "$pkg/Sources/PGPhone" "$pkg/Tests/PGPhoneTests"

gen="$(mktemp -d)"
trap 'rm -rf "$gen"' EXIT
scripts/gen-bindings.sh swift "$gen"

cp "$gen/pgphone_coreFFI.h" "$pkg/Sources/pgphone_coreFFI/"
cat > "$pkg/Sources/pgphone_coreFFI/module.modulemap" <<'EOF'
module pgphone_coreFFI {
    header "pgphone_coreFFI.h"
    link "pgphone_core"
    export *
}
EOF
cp "$gen/pgphone_core.swift" ios/PGPhone/Logic/*.swift "$pkg/Sources/PGPhone/"
cp ios/PGPhoneTests/*.swift "$pkg/Tests/PGPhoneTests/"

cat > "$pkg/Package.swift" <<'EOF'
// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "PGPhone",
    platforms: [.macOS(.v13)],
    targets: [
        .systemLibrary(name: "pgphone_coreFFI"),
        .target(name: "PGPhone", dependencies: ["pgphone_coreFFI"]),
        .testTarget(name: "PGPhoneTests", dependencies: ["PGPhone"]),
    ]
)
EOF

export PGPHONE_FIXTURES="$root/core/tests/fixtures/gnupg"
export LD_LIBRARY_PATH="$root/target/debug${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$root/target/debug${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
swift test --package-path "$pkg" \
  -Xlinker "-L$root/target/debug" -Xlinker -rpath -Xlinker "$root/target/debug" "$@"
