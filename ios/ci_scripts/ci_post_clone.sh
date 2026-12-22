#!/bin/sh
# Xcode Cloud runs this after cloning. The Rust core is not checked in as a binary, so it is
# built here before Xcode builds the app.
set -eu

# rustup-init is pinned by version and SHA-256, so a changed download is never run. To update:
# take the new version's checksums from
# https://static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init.sha256
rustup_version=1.29.3
case "$(uname -m)" in
  arm64)
    target=aarch64-apple-darwin
    sha256=63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f ;;
  x86_64)
    target=x86_64-apple-darwin
    sha256=bc107f1fb0228de7fa32413c89c1b305cea9cd256e94b01150cd054128145429 ;;
  *) echo "unknown architecture: $(uname -m)" >&2; exit 1 ;;
esac
dir="$(mktemp -d)"
curl --proto '=https' --tlsv1.2 -sSf -o "$dir/rustup-init" \
  "https://static.rust-lang.org/rustup/archive/$rustup_version/$target/rustup-init"
echo "$sha256  $dir/rustup-init" | shasum -a 256 -c -
chmod +x "$dir/rustup-init"
"$dir/rustup-init" -y --no-update-default-toolchain --default-toolchain none --profile minimal
rm -rf "$dir"
. "$HOME/.cargo/env"

cd "$CI_PRIMARY_REPOSITORY_PATH"
# Installs the version in rust-toolchain.toml.
rustup toolchain install --no-self-update
scripts/build-xcframework.sh
