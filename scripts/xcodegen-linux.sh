#!/usr/bin/env bash
# Regenerates ios/iPGPhone.xcodeproj with XcodeGen on Linux (built from /opt/xcodegen-src).
#
# XcodeGen on Linux needs LOGNAME/USER, otherwise it stops with "Couldn't find current
# username" without writing anything. It also writes the .app/.xctest/.appex references with
# explicitFileType/lastKnownFileType differently than on a Mac; those lines are changed back so
# that an unchanged project.yml gives an empty diff. On a Mac: `xcodegen generate --spec ios/project.yml`.
set -euo pipefail
cd "$(dirname "$0")/../ios"

xcodegen="${XCODEGEN:-/opt/xcodegen-src/.build/out/Products/Release-linux-x86_64/xcodegen}"
LOGNAME="${LOGNAME:-$(id -un)}" USER="${USER:-$(id -un)}" "$xcodegen" generate --quiet --spec project.yml

f=iPGPhone.xcodeproj/project.pbxproj
sed -i -E 's#\{isa = PBXFileReference; includeInIndex = 0; lastKnownFileType = (wrapper\.application); path = ([A-Za-z]+\.app); sourceTree#{isa = PBXFileReference; explicitFileType = \1; includeInIndex = 0; path = \2; sourceTree#' "$f"
sed -i -E 's#\{isa = PBXFileReference; explicitFileType = ([a-z."-]+); includeInIndex = 0; path = ([A-Za-z]+\.(xctest|appex)); sourceTree#{isa = PBXFileReference; includeInIndex = 0; lastKnownFileType = \1; path = \2; sourceTree#' "$f"
