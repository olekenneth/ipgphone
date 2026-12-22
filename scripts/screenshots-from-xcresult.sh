#!/usr/bin/env bash
# Extracts the screenshots from a test result (.xcresult), for example downloaded from Xcode Cloud
# (App Store Connect → Xcode Cloud → the build → Artifacts, or Xcode → Report navigator), and
# puts them in appstore/screenshots/<language>/ as scripts/appstore-push.sh expects. Requires Xcode 16+.
#
#   scripts/screenshots-from-xcresult.sh ~/Downloads/Screenshots.xcresult
set -euo pipefail
[ $# -eq 1 ] || { echo "Usage: $0 <path to .xcresult>" >&2; exit 2; }
result="$1"
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
xcrun xcresulttool export attachments --path "$result" --output-path "$tmp"

out="$PWD/appstore/screenshots"
rm -rf "$out"
python3 -I - "$tmp" "$out" <<'EOF'
import json, pathlib, re, shutil, sys
src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
count = 0
for test in json.loads((src / "manifest.json").read_text()):
    for a in test.get("attachments", []):
        # The name is "<language>-<no>-<screen>" from ScreenshotTests, often followed by _0_<UUID>.
        m = re.match(r"([a-z]{2}(?:-[A-Za-z]+)?)-(\d\d-[a-z-]+)", a.get("suggestedHumanReadableName", ""))
        if not m:
            continue
        target = out / m.group(1) / f"{m.group(2)}.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src / a["exportedFileName"], target)
        print(target.relative_to(out.parent.parent))
        count += 1
sys.exit(0 if count else "No screenshots found in the test result")
EOF
