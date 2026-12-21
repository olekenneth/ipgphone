# AGENTS.md

Guidance for coding agents working in this repository. Read this first, then
[docs/design.md](docs/design.md) (architecture and safety rules) and
[docs/roadmap.md](docs/roadmap.md) (what is left before and after launch).

## Language

**Everything in the repository is written in English:** code comments, doc comments, docs,
READMEs, scripts and their output, commit messages, PR titles and descriptions, and test names.

- User-facing app strings are the exception: they are localized. English is the development
  language (`ios/project.yml`); every string must also be translated in each `*.lproj`
  (`scripts/check-localization.py` enforces this).
- When you touch a file that still has Norwegian comments, translate the comments you touch.
- Chat with the owner may be in Norwegian; that does not change the rule for the repository.

## Layout

| Path | Contents |
|---|---|
| `core/` | `pgphone-core`: OpenPGP messages (rPGP) and the OpenPGP card protocol, no I/O, exported with UniFFI |
| `ios/PGPhone/Logic/` | Card session, key storage, messages. No SwiftUI or YubiKit, so it is testable without Xcode |
| `ios/PGPhone/UI/` | SwiftUI, YubiKey transport (NFC, USB-C), Secure Enclave |
| `ios/PGPhoneShare/` | Share extension (encrypt only; CoreNFC does not work in extensions) |
| `ios/PGPhoneTests/`, `ios/PGPhoneUITests/` | Swift tests against a fake card; screenshot UI test |
| `appstore/` | App Store metadata (fastlane deliver format), public support and privacy pages |
| `scripts/` | Build, bindings, fixtures, screenshots, App Store upload |

`ios/PGPhone.xcodeproj` is generated from `ios/project.yml`. Change the YAML, then run
`scripts/xcodegen-linux.sh` (Linux) or `xcodegen generate --spec ios/project.yml` (Mac). New Swift
files must be added this way.

## Build and verify

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo deny --all-features check          # advisories, licenses, sources (deny.toml)
scripts/test-python-bindings.sh          # UniFFI end to end
scripts/check-localization.py
scripts/check-ios.sh                     # core as iOS static libraries
scripts/test-swift.sh                    # Swift logic; needs a Swift toolchain
```

Know the limits of where you run:

- The Linux host has **no Swift toolchain and no Xcode**. Swift code changed there is not
  compiled. Say so when reporting, and keep such changes on a branch until Xcode Cloud has built
  them (see below).
- GitHub Actions (`security.yml`, `ios.yml`, `screenshots.yml`) may be blocked by billing. A red
  run with "job was not started" is not a test failure, but it is also not a pass. Run the checks
  locally and report which ones ran.
- If a change to `core/` alters the UniFFI interface, Swift must change in the same branch.
  Compare `scripts/gen-bindings.sh swift <dir>` before and after to know.
- NFC, USB-C and Secure Enclave behaviour can only be confirmed on a physical iPhone. Add such
  checks to phase 4 (device verification) in `docs/roadmap.md` instead of claiming them.

## Branches and git

- `main` is the default branch. Xcode Cloud may build it, so a push to `main` can produce a
  TestFlight build.
- Rust-only changes may go to `main` when the checks above pass and the bindings are unchanged.
  Swift changes go to a branch (e.g. `security/swift-v1`) and are merged after Xcode Cloud has built
  them and, where it matters, after a device test.
- Several sessions may work in this repository and its worktrees at the same time. Stage explicit
  paths only (never `git add -A` or `git add .`), and do not touch files another session owns.
  Never run `git stash`, `git reset --hard`, `git checkout .`, `git clean` or `git rebase` on a
  shared working tree.
- No AI attribution anywhere: no `Co-authored-by` trailers for agents or models, no "Generated
  with" footers, in commits, PRs or release notes.

## Security rules

The safety rules in `docs/design.md` are requirements, not suggestions: the PIN is sent at most
once and never stored, plaintext never touches disk, nothing remote is loaded when showing
decrypted content, and signatures count only when the key was valid at signing time. Any change
in these areas needs a test (Rust or `PGPhoneTests`) that fails without the change.

Debug-only code (`ScreenshotDemo`, the `AppLocation` overrides) must stay inside `#if DEBUG`.

## Secrets

Never commit or print secrets. The App Store Connect API key and the local App Store settings live
outside the repository (`scripts/appstore-push.sh` documents where). The test keys in
`core/tests/fixtures/` are throwaway keys without a passphrase and are the only private keys that
belong in the repository.
