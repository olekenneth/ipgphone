#!/bin/sh
# Xcode Cloud runs this after cloning. The Rust core is not checked in as a binary, so it is
# built here before Xcode builds the app.
set -eu

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"

cd "$CI_PRIMARY_REPOSITORY_PATH"
scripts/build-xcframework.sh
