#!/usr/bin/env bash
# Uploads App Store metadata and screenshots to App Store Connect with fastlane deliver.
# The binary is not uploaded from here; Xcode Cloud builds and submits it.
#
# Without flags, everything is checked locally (character limits, URLs, screenshots, API key) and
# nothing is sent. Runs on Linux and macOS (Ruby + bundler).
#
#   scripts/appstore-push.sh                 # dry run: checks everything, sends nothing
#   scripts/appstore-push.sh --fetch         # fetch screenshots from the last successful "Screenshots" run
#   scripts/appstore-push.sh --upload        # upload metadata and screenshots (no submission)
#   scripts/appstore-push.sh --upload --submit [--build 42]
#                                            # additionally: submit the version for Apple review
#   scripts/appstore-push.sh --mac [...]     # the same for the Mac app (the macOS platform of the app)
#
# The Mac app is the same app in App Store Connect, with its own version, description and
# screenshots. With --mac the texts in appstore/metadata-mac replace the iPhone texts of the same
# name, and the screenshots come from appstore/screenshots-mac. They are taken by hand on a Mac
# (1280×800, 1440×900, 2560×1600 or 2880×1800), so --fetch does not apply.
#
# The API key (App Store Connect → Users and Access → Integrations, role App Manager) is read from
# $ASC_API_KEY or ~/.config/apple/asc-api-key.json, in fastlane format
# {"key_id": "…", "issuer_id": "…", "key": "-----BEGIN PRIVATE KEY-----\n…"}. It must never go
# into the repository.
#
# The support and privacy URLs are not in the repository. They are read from $SUPPORT_URL and
# $PRIVACY_URL, or from ~/.config/ipgphone/appstore.env (SUPPORT_URL=…, PRIVACY_URL=…), and
# written for every language into a temporary copy of appstore/metadata. The contact for the
# review is personal data and is also kept out of the repository: REVIEW_FIRST_NAME,
# REVIEW_LAST_NAME, REVIEW_EMAIL and REVIEW_PHONE (+country code) in the same file.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"

fetch=0 upload=0 submit=0 mac=0 build=""
while [ $# -gt 0 ]; do
    case "$1" in
        --fetch) fetch=1 ;;
        --upload) upload=1 ;;
        --submit) submit=1 ;;
        --mac) mac=1 ;;
        --build) build="$2"; shift ;;
        -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done
[ "$submit" = 0 ] || [ "$upload" = 1 ] || { echo "--submit requires --upload" >&2; exit 2; }
[ "$mac" = 0 ] || [ "$fetch" = 0 ] || { echo "--fetch does not apply to --mac" >&2; exit 2; }

bundle_id="no.pgphone.PGPhone"
version="$(sed -n "s/^ *MARKETING_VERSION: '\(.*\)'/\1/p" ios/project.yml | head -1)"
config="${APPSTORE_ENV:-${XDG_CONFIG_HOME:-$HOME/.config}/ipgphone/appstore.env}"
# shellcheck disable=SC1090
[ ! -r "$config" ] || . "$config"
metadata="$(mktemp -d)"
trap 'rm -rf "$metadata"' EXIT
cp -R "$root/appstore/metadata/." "$metadata/"
platform=ios
screenshots="$root/appstore/screenshots"
if [ "$mac" = 1 ]; then
    platform=osx
    screenshots="$root/appstore/screenshots-mac"
    cp -R "$root/appstore/metadata-mac/." "$metadata/"
fi
for dir in "$metadata"/*/; do
    [ "$(basename "$dir")" != review_information ] || continue
    [ -z "${SUPPORT_URL:-}" ] || printf '%s\n' "$SUPPORT_URL" > "$dir/support_url.txt"
    [ -z "${PRIVACY_URL:-}" ] || printf '%s\n' "$PRIVACY_URL" > "$dir/privacy_url.txt"
done
review="$metadata/review_information"
[ -z "${REVIEW_FIRST_NAME:-}" ] || printf '%s\n' "$REVIEW_FIRST_NAME" > "$review/first_name.txt"
[ -z "${REVIEW_LAST_NAME:-}" ] || printf '%s\n' "$REVIEW_LAST_NAME" > "$review/last_name.txt"
[ -z "${REVIEW_EMAIL:-}" ] || printf '%s\n' "$REVIEW_EMAIL" > "$review/email_address.txt"
[ -z "${REVIEW_PHONE:-}" ] || printf '%s\n' "$REVIEW_PHONE" > "$review/phone_number.txt"
key="${ASC_API_KEY:-${XDG_CONFIG_HOME:-$HOME/.config}/apple/asc-api-key.json}"
problems=0
fail() { echo "  ✗ $*" >&2; problems=$((problems + 1)); }

echo "App: $bundle_id, version $version, platform $platform"

# --- Screenshots from GitHub Actions ---------------------------------------------------------
if [ "$fetch" = 1 ]; then
    run="$(gh run list --workflow screenshots.yml --status success --limit 1 \
        --json databaseId -q '.[0].databaseId')"
    [ -n "$run" ] || { echo "No successful run of screenshots.yml. Start one: gh workflow run screenshots.yml" >&2; exit 1; }
    echo "Fetching screenshots from run $run"
    rm -rf "$screenshots"
    gh run download "$run" --name screenshots --dir "$screenshots"
fi

# --- Local checks ------------------------------------------------------------------------------
echo "Metadata:"
python3 -I - "$metadata" <<'EOF' || problems=$((problems + 1))
import pathlib, sys
root = pathlib.Path(sys.argv[1])
# App Store Connect limits (characters; keywords in bytes).
limits = {"name.txt": 30, "subtitle.txt": 30, "promotional_text.txt": 170,
          "description.txt": 4000, "release_notes.txt": 4000}
required = ["name.txt", "subtitle.txt", "description.txt", "keywords.txt",
            "support_url.txt", "privacy_url.txt"]
bad = 0
for locale in sorted(p for p in root.iterdir() if p.is_dir() and p.name != "review_information"):
    for name in required:
        if not (locale / name).is_file():
            print(f"  ✗ {locale.name}/{name} missing"); bad += 1
    for f in sorted(locale.glob("*.txt")):
        text = f.read_text().strip()
        n, limit = len(text), limits.get(f.name)
        if f.name == "keywords.txt":
            n, limit = len(text.encode()), 100
        if limit and n > limit:
            print(f"  ✗ {locale.name}/{f.name}: {n} > {limit}"); bad += 1
    print(f"  ✓ {locale.name}")
sys.exit(1 if bad else 0)
EOF

echo "URLs:"
[ -n "${SUPPORT_URL:-}" ] || fail "SUPPORT_URL missing (in $config or the environment)"
[ -n "${PRIVACY_URL:-}" ] || fail "PRIVACY_URL missing (in $config or the environment)"
for url in $(cat "$metadata"/*/support_url.txt "$metadata"/*/privacy_url.txt 2>/dev/null | sort -u); do
    code="$(curl -s -o /dev/null -w '%{http_code}' -L --max-time 15 "$url" || true)"
    # Apple only opens the URLs during review, so a private repository only blocks --submit.
    if [ "$code" = 200 ]; then echo "  ✓ $url"
    elif [ "$submit" = 1 ]; then fail "$url returns $code (must be public before submission)"
    else echo "  ! $url returns $code (must be public before --submit)"; fi
done

echo "Screenshots:"
if [ -d "$screenshots" ] && [ -n "$(find "$screenshots" -name '*.png' -print -quit)" ]; then
    python3 -I - "$screenshots" "$platform" <<'EOF' || problems=$((problems + 1))
import pathlib, struct, sys
if sys.argv[2] == "osx":
    # Sizes App Store Connect accepts for the Mac (16:10).
    ok = {(1280, 800), (1440, 900), (2560, 1600), (2880, 1800)}
else:
    # Sizes App Store Connect accepts for 6.9" and 6.5" iPhones (portrait).
    ok = {(1320, 2868), (1290, 2796), (1242, 2688), (1284, 2778)}
bad = 0
for locale in sorted(p for p in pathlib.Path(sys.argv[1]).iterdir() if p.is_dir()):
    files = sorted(locale.glob("*.png"))
    for f in files:
        w, h = struct.unpack(">II", f.read_bytes()[16:24])
        if (w, h) not in ok:
            print(f"  ✗ {locale.name}/{f.name}: {w}×{h}"); bad += 1
    if not 1 <= len(files) <= 10:
        print(f"  ✗ {locale.name}: {len(files)} images (1–10)"); bad += 1
    print(f"  {'✓' if not bad else '·'} {locale.name}: {len(files)} images")
sys.exit(1 if bad else 0)
EOF
else
    if [ "$mac" = 1 ]; then fail "none in appstore/screenshots-mac (take them on a Mac, one folder per language)"
    else fail "none in appstore/screenshots (run with --fetch after \"gh workflow run screenshots.yml\")"; fi
fi

echo "API key:"
if [ -r "$key" ] && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert all(d.get(k) for k in ("key_id","issuer_id","key"))' "$key" 2>/dev/null; then
    echo "  ✓ $key"
else
    fail "missing or incomplete: $key"
fi

if [ "$problems" -gt 0 ]; then
    echo "$problems problem(s). Nothing was sent." >&2
    exit 1
fi
if [ "$upload" = 0 ]; then
    echo "Everything looks right. Dry run: nothing was sent. Use --upload to upload."
    exit 0
fi

# --- Upload -----------------------------------------------------------------------------------
cd appstore
bundle config set --local path vendor/bundle >/dev/null
bundle check >/dev/null 2>&1 || bundle install --quiet

args=(
    --api_key_path "$key"
    --app_identifier "$bundle_id"
    --platform "$platform"
    --app_version "$version"
    --metadata_path "$metadata"
    --screenshots_path "$screenshots"
    --skip_binary_upload true
    --overwrite_screenshots true
    --precheck_include_in_app_purchases false
    --automatic_release false
    --force true
)
if [ "$submit" = 1 ]; then
    args+=(--submit_for_review true --run_precheck_before_submit true
        --submission_information '{"add_id_info_uses_idfa": false}')
    [ -z "$build" ] || args+=(--build_number "$build")
else
    args+=(--submit_for_review false --run_precheck_before_submit false)
fi

# fastlane reads the metadata in the locale encoding; without UTF-8 it fails on non-ASCII text.
LC_ALL=C.UTF-8 LANG=C.UTF-8 FASTLANE_SKIP_UPDATE_CHECK=1 FASTLANE_HIDE_CHANGELOG=1 FASTLANE_OPT_OUT_USAGE=1 \
    bundle exec fastlane deliver "${args[@]}"
