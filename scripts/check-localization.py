#!/usr/bin/env python3
"""Checks that every string in the Swift code is translated into every language.

The strings in the code are English and are used as keys. The script finds the strings passed to
SwiftUI and to `localized(...)`, and fails if any is missing from a `<lang>.lproj/Localizable.strings`
(other than en.lproj), if a file has translations that are no longer used, or if a translation
has different format placeholders than its key. InfoPlist.strings must have the same keys in
every language.
"""
import glob
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1] / "ios/iPGPhone"
STRING = r'"((?:[^"\\]|\\.)*)"'
CALL = re.compile(
    r"(?<![\w\"])(?:Text|Label|Button|Section|LabeledContent|TextField|SecureField|navigationTitle"
    r"|confirmationDialog|localized|slot|Toggle|LocalizedStringResource|IntentDescription"
    r"|TypeDisplayRepresentation\(name:)\(?\s*" + STRING,
    re.S,
)
# Strings passed on as LocalizedStringKey parameters, e.g. PinSheet(title: "...").
LABELED = re.compile(r"\b(?:title|actionTitle|prompt):\s*" + STRING)
# App Intents: static var title: LocalizedStringResource = "...".
RESOURCE = re.compile(r"LocalizedStringResource\s*=\s*" + STRING)
TERNARY = re.compile(r"\?\s*" + STRING + r"\s*:\s*" + STRING)
# Symbol names and other things that are not text.
IGNORE = re.compile(r"^[a-z0-9.]+$")


def keys_in_code():
    found = set()
    paths = glob.glob(str(ROOT / "**/*.swift"), recursive=True)
    paths += glob.glob(str(ROOT.parent / "iPGPhoneShare/**/*.swift"), recursive=True)
    # The Mac app uses the same Localizable.strings as the iPhone app.
    paths += glob.glob(str(ROOT.parent / "iPGPhoneMac/**/*.swift"), recursive=True)
    for path in paths:
        source = pathlib.Path(path).read_text(encoding="utf-8")
        raw = [m.group(1) for m in CALL.finditer(source)]
        raw += [m.group(1) for m in LABELED.finditer(source)]
        raw += [m.group(1) for m in RESOURCE.finditer(source)]
        for m in TERNARY.finditer(source):
            raw += [m.group(1), m.group(2)]
        for key in raw:
            # SwiftUI turns \(Int(...)) into %lld and other interpolation into %@.
            key = re.sub(r"\\\((Int\()?[^)]*\)\)?", lambda m: "%lld" if m.group(1) else "%@", key)
            if not IGNORE.match(key):
                found.add(key.replace('\\"', '"'))
    return found


ENTRY = re.compile(r"^" + STRING + r"\s*=\s*" + STRING + r"\s*;", re.M)
PLACEHOLDER = re.compile(r"%(?:\d+\$)?(?:lld|ld|d|@)")


def entries(path):
    text = path.read_text(encoding="utf-8")
    return {m.group(1).replace('\\"', '"'): m.group(2) for m in ENTRY.finditer(text)}


def placeholders(s):
    return sorted(re.sub(r"\d+\$", "", p) for p in PLACEHOLDER.findall(s))


code = keys_in_code()
languages = sorted(p.parent.name[:-6] for p in ROOT.glob("*.lproj/Localizable.strings"))
plist_keys = set(entries(ROOT / "en.lproj/InfoPlist.strings"))
problems = 0
for lang in languages:
    if lang == "en":
        continue
    strings = entries(ROOT / f"{lang}.lproj/Localizable.strings")
    for key in sorted(code - set(strings)):
        print(f"{lang}: missing: {key}"); problems += 1
    for key in sorted(set(strings) - code):
        print(f"{lang}: no longer used: {key}"); problems += 1
    for key, value in strings.items():
        if placeholders(key) != placeholders(value):
            print(f"{lang}: placeholders differ: {key} -> {value}"); problems += 1
    plist = ROOT / f"{lang}.lproj/InfoPlist.strings"
    if not plist.is_file() or set(entries(plist)) != plist_keys:
        print(f"{lang}: InfoPlist.strings does not have the same keys as en"); problems += 1
if problems:
    sys.exit(1)
print(f"ok: {len(code)} strings translated into {', '.join(l for l in languages if l != 'en')}")
