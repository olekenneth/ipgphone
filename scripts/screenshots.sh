#!/usr/bin/env bash
# Takes the App Store screenshots in an iPhone simulator (6.9", 1320 × 2868) in Norwegian and
# English. Requires a Mac with Xcode and a prior run of scripts/build-xcframework.sh. The images
# end up in appstore/screenshots/<language>/, where scripts/appstore-push.sh picks them up.
#
# Used by the "Screenshots" workflow on GitHub (`gh workflow run screenshots.yml`), which
# uploads them as the "screenshots" artifact.
#
#   scripts/screenshots.sh                     # iPhone 16 Pro Max or the newest "Pro Max"
#   DEVICE="iPhone 17 Pro Max" scripts/screenshots.sh
set -euo pipefail
cd "$(dirname "$0")/.."

out="$PWD/appstore/screenshots"
rm -rf "$out" build/screenshots.xcresult
mkdir -p "$out" build

name="${DEVICE:-}"
udid="$(xcrun simctl list devices available -j | NAME="$name" python3 -c '
import json, os, sys
want = os.environ["NAME"]
devices = [d for r, ds in sorted(json.load(sys.stdin)["devices"].items()) if "iOS" in r for d in ds]
pick = [d for d in devices if d["name"] == want] if want else []
pick = pick or [d for d in devices if d["name"] == "iPhone 16 Pro Max"]
pick = pick or [d for d in devices if d["name"].endswith("Pro Max")]
if not pick:
    sys.exit("No suitable iPhone simulator found")
print(pick[-1]["udid"])')"

xcrun simctl boot "$udid" 2>/dev/null || true
xcrun simctl bootstatus "$udid" -b
# Clean status bar: 9:41, full battery and full signal.
xcrun simctl status_bar "$udid" override --time "9:41" --dataNetwork wifi --wifiMode active \
    --wifiBars 3 --cellularMode active --cellularBars 4 --batteryState charged --batteryLevel 100

set -o pipefail
TEST_RUNNER_SCREENSHOT_DIR="$out" xcodebuild test \
    -project ios/iPGPhone.xcodeproj -scheme Screenshots \
    -destination "platform=iOS Simulator,id=$udid" \
    -resultBundlePath "$PWD/build/screenshots.xcresult" \
    -skipPackagePluginValidation \
    | tee build/screenshots.log | grep -E "error|Test (Case|Suite)|TEST|Executed" || true
grep -q "TEST SUCCEEDED" build/screenshots.log

find "$out" -name '*.png' | sort
count="$(find "$out" -name '*.png' | wc -l | tr -d ' ')"
[ "$count" -gt 0 ] || { echo "No screenshots were written" >&2; exit 1; }
