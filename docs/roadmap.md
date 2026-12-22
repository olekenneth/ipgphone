# Roadmap: what is left

Status as of 21 December 2026 (`main` at v1.0). Each item has an owner (**owner** = the project
owner, **agent** = can be done in the repository), what "done" means, and how it is verified.
Security findings keep their IDs from the security review (H = high, M = medium, L = low).

Work through the phases in order. Phase 1 blocks the App Store submission; the rest can follow
in updates.

## Phase 0 – Unblock (owner)

| # | Item | Done when |
|---|---|---|
| 0.1 | Fix GitHub Actions billing, or accept that CI does not run | A `security.yml` run on `main` starts and passes |
| 0.2 | Make the repository public when the submission is ready (decided 22 December 2026). The support and privacy URLs point to `main` and return 404 until then. First decide what to do about `refs/pull/1` on GitHub: it still has the history from before v1.0 (with a work email address in one commit), becomes readable for everyone and cannot be deleted with git. Either accept it, ask GitHub Support to remove it, or publish a new repository | Both URLs return 200 without login |
| 0.3 | ~~App Store Connect API key~~ | Done: the dry run finds the key (21 December 2026) |
| 0.4 | Check which branch the Xcode Cloud archive workflow starts on. `master` no longer exists on GitHub; it should be `main` | A push to `main` produces a build |
| 0.5 | Xcode Cloud workflow that builds and tests any branch on request (scheme `PGPhone`, and `Screenshots` when needed) | `security/swift-v1` has a green build and test run |
| 0.6 | The Xcode Cloud workflow `Default` prepares archives for App Store Connect since 22 December 2026. Builds up to 54 were "Internal Testing Only" and cannot be submitted | Version 1.0 has a build from 55 or later |

## Phase 1 – Launch blockers (security)

**Status 22 December 2026:** 1.2, 1.3 and the items marked *done* in phases 2 and 3 are
implemented on `security/hardening-v1`, which replaces `security/swift-v1`. The Rust and `Logic/`
tests pass on Linux, and Xcode Cloud compiled the app (build 54). Its workflow does not run
`PGPhoneTests`. The owner tested build 54 on a device the same
day and reported that everything works, and the branch was merged to `main`.

### 1.1 H1 – Own key can be taken over by an imported key

`KeyStore.rememberOwnKey` replaced the own key with the first saved key that contained the card's
decryption fingerprint. A crafted key holding the victim's public subkey plus the attacker's
encryption subkey turns "Also encrypt to me" into "also encrypt to the attacker".

- **Fix (merged to `main` on 21 December 2026 at the owner's request, not compiled before the
  merge):** `OwnKey.automatic` in `Logic/` sets the own key only when none is set (or the set
  key was deleted), and only when exactly one saved key matches. What is left is the Xcode Cloud
  build and a device test. The L5 part of `security/swift-v1` was not merged (see phase 2).
  Test: `testOwnKeyIsOnlySetAutomaticallyWhenUnambiguous`.
- **Owner:** owner (device test).
- **Done when:** Xcode Cloud builds `main`, `PGPhoneTests` pass, and on a device: reading the
  YubiKey with one matching key sets the own key; with an own key already set nothing changes.

### 1.2 M3 – Keys are imported without confirmation

Opening a file (`Router.open`), looking up an unknown signer (`DecryptView`), fetching from the
card URL and the import sheet (`KeysView`) all call `KeyStore.importKeys` directly. This is the
delivery route for H1 and M2.

- **Fix:** a confirmation sheet before anything is saved. It shows the primary fingerprint
  (grouped), the user IDs, whether the key is new or updates a saved key, and a warning when the
  update removes a revocation or replaces a verified key's content. Importing never triggers the
  own-key logic.
- **Design:** put the decision in `Logic/` as a pure function, e.g.
  `ImportPreview.make(incoming: [CertificateInfo], saved: [StoredKey]) -> [ImportPreview]`, with
  cases `new`, `unchanged`, `update(addsSubkeys:, addsUserIDs:, dropsRevocation:)`. The UI only
  renders it. Refreshing a saved key from the network (`KeysView` refresh) goes through the same
  preview.
- **Owner:** agent (Swift branch `security/import-v1`, built by Xcode Cloud).
- **Tests:** `PGPhoneTests` for every preview case; a UI path check on device for each of the four
  entry points.

### 1.3 M2 – Importing replaces a saved key instead of merging it

`KeyStorage.store` overwrites `<fingerprint>.asc`. An old copy without the revocation signature
un-revokes the key, and the "verified" mark survives.

- **Fix in the core:** `merge_certificates(saved: String, incoming: String) -> String` (UniFFI)
  that unions the packets of two copies of the same primary key: user IDs and their signatures,
  subkeys and their binding and revocation signatures, direct-key signatures and revocations.
  Signatures are deduplicated by their serialized bytes; only valid ones are kept (verify against
  the primary as `cert.rs` does today). Different primary fingerprints are an error.
- **Swift:** `KeyStorage.store` merges when the file exists; `ImportPreview` (1.2) uses the merge
  result to describe the change.
- **Owner:** agent. Core part can land on `main` only together with the Swift part, because it
  changes the UniFFI interface.
- **Tests (Rust):** new fixtures from `scripts/make-fixtures.sh`:
  1. old copy (before revocation) merged into the revoked copy stays revoked, and the reverse
     order gives the same result;
  2. a copy with a new encryption subkey adds the subkey;
  3. a copy with a new user ID adds it, and a user ID without a valid self-signature is dropped;
  4. merging with a different key fails.

## Phase 2 – Hardening (first update)

| ID | Item | Fix | Verify |
|---|---|---|---|
| L5 | *Done.* PIN left in memory after errors | On `security/swift-v1`: the PIN field is cleared on every error except "last attempt", and the app's `Data` copy is zeroed. **Owner decides on device:** the user must retype the PIN when NFC contact drops. Alternative: clear only when the card answered | Device test of a dropped NFC session |
| M4 | *Done.* Quick Look is offered for every decrypted file type (HTML, SVG, web archives, Office) | Offer Quick Look only for PDF, images, video and plain text. Show HTML/SVG/XML as source or in the locked-down HTML view; other types only "Save to Files" | `PGPhoneTests` for the type allowlist in `DecryptedContent` |
| L1 | *Done.* `ipgphone://encrypt?to=` replaces the recipients under a draft | Add the recipient instead of replacing, or ask when the draft is not empty | `PGPhoneTests` on the router decision |
| L4 | *Done.* Plaintext can end up in the app switcher snapshot | Cover decrypted content when the scene becomes `.inactive` | Device test |
| L8 | *Done.* The 2 MB key-fetch limit is checked after the whole download | Stream with `URLSession.bytes(for:)` and stop at the limit; reject a larger `Content-Length` early | `PGPhoneTests` with a fake `URLProtocol` |
| L9 | *Done.* The share extension preselects last time's recipients | Start empty, or show the preselected recipients prominently before encrypting | Device test |
| L2 | *Done.* MD5 and SHA-1 data signatures are accepted | Reject MD5 always and SHA-1 for data signatures in `verify.rs` (judge returns Invalid) | Rust tests with fixtures signed with `--digest-algo SHA1/MD5` |
| Info | *Done.* Third-party keyboards see typed plaintext | Refuse custom keyboards in the app (`application(_:shouldAllowExtensionPointIdentifier:)`) | Device test |
| Info | *Done.* "Copy link" uses the general pasteboard without `localOnly` | Use `Clipboard` with `localOnly` | Code review |
| Follow-up | SHA-1 and MD5 self-signatures on keys are accepted as rPGP allows them | Decide on a cut-off date for SHA-1, as other OpenPGP software has. Rejecting all of them breaks old keys | Rust tests with old keys |
| Info | Secure Enclave key access class | Consider `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, so keys go away if the passcode is removed. Owner decision: it destroys the key in that case | Device test |

L1 touches `EncryptView` (the full-screen composer with recipient chips) and `Router`; L9 touches
`ShareViewController`. Check that no other session has open work in those files first.

## Phase 3 – Supply chain

| ID | Item | Fix |
|---|---|---|
| L6 | *Done.* The shipped binary is built with an unpinned Rust toolchain fetched with `curl \| sh` | Add `rust-toolchain.toml` with a fixed version (≥ 1.89, required by rPGP 0.23). Add `--locked` to `cargo rustc` in `scripts/build-xcframework.sh`. In `ios/ci_scripts/ci_post_clone.sh`, download a pinned `rustup-init` and check its SHA-256 before running it |
| – | Dependabot PRs #2 (rubyzip 3) and #3 (excon 1) for fastlane | They need fastlane 2.243, which requires Ruby 3.3; the Linux host has 3.1. The gems are only used by `scripts/appstore-push.sh` with our own files and Apple's API, not in the app. Upgrade Ruby first, then check `bundle exec fastlane --version` and a dry run |
| – | YubiKit is pinned to 1.5.0 and not covered by Dependabot | Check releases by hand each month |
| – | GitHub secret scanning | Owner decision (may cost money for a private repository; free once public) |

## Phase 4 – Device verification

Nothing below can be checked without an iPhone and a YubiKey. Record the result here with the date.

The checked items were reported as working by the owner on build 54 (22 December 2026), with the
owner's own keys. The PIN being cleared after a dropped NFC session (L5) is accepted. The two open
items need special messages or card setups and have not been confirmed separately.

- [x] Phase 5 (decrypted content views) and phase 6 (Secure Enclave keys) end to end.
- [x] rPGP 0.23 regression: decrypt, sign, verify and encrypt with RSA, cv25519 and P-256 keys,
      over NFC and USB-C.
- [ ] Signature rules: a message signed by a revoked subkey shows as invalid; an old signature from
      an expired subkey shows as valid.
- [x] Security fixes from phases 1 and 2:
  - [x] The import sheet from all entry points: opened file, unknown signer, address on the card,
        keys.openpgp.org, paste, WKD and "Update from keyserver". Cancel stores nothing. Also open a
        key file while another sheet is showing.
  - [x] First run: read the YubiKey, fetch the key, turn on "Use as my key".
  - [x] The cover shows in the app switcher with decrypted content open, also over the full-screen
        HTML view and Quick Look, and goes away after Face ID and NFC.
  - [x] A third-party keyboard cannot be chosen in the app.
  - [x] The PIN field is empty after a dropped NFC session (L5: decide whether that is acceptable).
  - [x] `ipgphone://encrypt?to=` asks when there is a draft.
  - [x] The share sheet starts without recipients.
- [ ] Known limitations in `docs/design.md`: KDF-DO on a real card, touch policy over NFC, USB-C
      with the smartcard entitlement, P-521.

## Phase 5 – Submission

1. Screenshots: done. The dry run finds 5 images of the right size for each of the 12 locales
   (21 December 2026). Take them again if the UI changes before submission.
2. `scripts/appstore-push.sh` dry run is clean apart from the URLs (0.2), then `--upload`.
3. In App Store Connect (not possible with the API key): App Privacy ("Data Not Collected"), age
   rating, price (free), availability in all countries except France (export compliance relies on
   that), copyright, and the build from Xcode Cloud.
4. Submit with `scripts/appstore-push.sh --upload --submit` or in the browser. The review notes ask
   Apple to test with a Secure Enclave key, so phase 6 must work on a device first.
5. If the name "iPGPhone" is rejected (guideline 5.2.5), rename and update `appstore/metadata/*/name.txt`.
