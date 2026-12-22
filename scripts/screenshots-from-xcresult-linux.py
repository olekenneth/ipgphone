#!/usr/bin/env python3
"""Extracts the App Store screenshots from an .xcresult bundle without Xcode (Linux or macOS).

Xcode Cloud stores the result as a "fileBacked2" bundle: every object in Data/ is a
zstd-compressed file named data.<id>, in Apple's typed key/value format with length-prefixed
strings (`K4:name[S6:StringK2:_vV13:no-02-encrypt]`). The objects are scanned for test
attachments (`ActionTestAttachment`), whose names come from ScreenshotTests: `<store language>-<nn>-<screen>`,
often followed by `_0_<UUID>`. Each payload is decompressed and written to
<out>/<store language>/<nn>-<screen>.png. Requires the `zstd` command.

    scripts/screenshots-from-xcresult-linux.py <path to .xcresult> [out dir]

The out dir defaults to appstore/screenshots and is replaced. es-ES is also copied to es-MX.
"""
import pathlib
import re
import shutil
import subprocess
import sys

NAME = re.compile(r"^([a-z]{2}(?:-[A-Za-z]+)?)-(\d\d-[a-z-]+?)(?:_\d+_[0-9A-F-]+)?(?:\.png)?$")


def read(data: pathlib.Path, ref: str) -> bytes:
    raw = (data / f"data.{ref}").read_bytes()
    if raw[:4] != b"\x28\xb5\x2f\xfd":
        return raw
    return subprocess.run(["zstd", "-dcq"], input=raw, capture_output=True, check=True).stdout


def string_after(raw: bytes, key: bytes, start: int):
    """Returns the length-prefixed string value of the first `key` after `start`."""
    i = raw.find(key, start)
    if i < 0:
        return None, start
    m = re.compile(rb"_vV(\d+):").search(raw, i)
    if not m:
        return None, start
    n = int(m.group(1))
    return raw[m.end():m.end() + n].decode(), m.end() + n


def attachments(raw: bytes, found):
    """Collects (name, payload id) for every ActionTestAttachment in an object."""
    # The first object of a type in a blob names it in full ("[T[K2:_nV20:ActionTestAttachment]"),
    # later ones refer to it in short form ("[S20:ActionTestAttachment").
    starts = [m.start() for m in re.finditer(rb"(?:\[S20:|_nV20:)ActionTestAttachment", raw)]
    for i, end in zip(starts, starts[1:] + [len(raw)]):
        chunk = raw[i:end]
        name, _ = string_after(chunk, b"K4:name[", 0)
        ref, _ = string_after(chunk, b"K10:payloadRef[", 0)
        if name and ref:
            found.append((name, ref))


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    bundle = pathlib.Path(sys.argv[1])
    root = pathlib.Path(__file__).resolve().parents[1]
    out = pathlib.Path(sys.argv[2]) if len(sys.argv) == 3 else root / "appstore/screenshots"
    data = bundle / "Data"
    found = []
    for path in data.iterdir():
        raw = read(data, path.name[len("data."):])
        if b"ActionTestAttachment" in raw:
            attachments(raw, found)
    if out.exists():
        shutil.rmtree(out)
    count = 0
    for name, ref in sorted(set(found)):
        m = NAME.match(name)
        if not m:
            continue
        png = read(data, ref)
        if png[:8] != b"\x89PNG\r\n\x1a\n":
            print(f"skipped {name}: not a PNG", file=sys.stderr)
            continue
        target = out / m.group(1) / f"{m.group(2)}.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(png)
        print(target)
        count += 1
    if not count:
        sys.exit("no screenshots found in the test result")
    # The test has one Spanish language; es-MX in App Store Connect gets the es-ES images.
    if (out / "es-ES").is_dir():
        shutil.copytree(out / "es-ES", out / "es-MX")
        print(out / "es-MX", "(copy of es-ES)")


if __name__ == "__main__":
    main()
