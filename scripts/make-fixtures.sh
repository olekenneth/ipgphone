#!/usr/bin/env bash
# Creates test fixtures with GnuPG: keys without a passphrase, one encrypted message per key and
# the session key as gpg itself reports it. The keys are for testing only and used nowhere else.
#
# The fixtures are checked in. Run the script only when they need to be regenerated.
set -euo pipefail

out="$(cd "$(dirname "$0")/.." && pwd)/core/tests/fixtures/gnupg"
home="$(mktemp -d)"
trap 'gpgconf --homedir "$home" --kill all 2>/dev/null || true; rm -rf "$home"' EXIT
chmod 700 "$home"
g() { gpg --homedir "$home" --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }

make() { # name, primary key, subkey
  local name="$1" uid="PGPhone test $1 <$1@example.org>" dir="$out/$1"
  mkdir -p "$dir"
  g --quick-generate-key "$uid" "$2" cert never
  local fpr
  fpr="$(g --list-keys --with-colons "$uid" | awk -F: '/^fpr:/ {print $10; exit}')"
  g --quick-add-key "$fpr" "$3" encr never
  g --armor --export "$fpr" > "$dir/cert.asc"
  g --armor --export-secret-keys "$fpr" > "$dir/secret.asc"
  printf 'Hei fra GnuPG til %s: æøå\n' "$name" > "$dir/plain.txt"
  g --armor --trust-model always --recipient "$fpr" --output - --encrypt "$dir/plain.txt" \
    > "$dir/message.asc"
  # The format is "<algorithm number>:<session key in hex>".
  g --show-session-key --decrypt "$dir/message.asc" 2>&1 >/dev/null \
    | sed -n "s/.*session key: '\(.*\)'.*/\1/p" > "$dir/session_key.txt"
  test -s "$dir/session_key.txt"
}

fpr_of() { g --list-keys --with-colons "$1" | awk -F: '/^fpr:/ {print $10; exit}'; }

# Keys for validity checks. Only the public part is stored, plus the private part where the
# tests decrypt with it.
make_validity() {
  local dir fpr other

  # The primary key expires in two years, the encryption key in one.
  dir="$out/expiring"; mkdir -p "$dir"
  g --quick-generate-key "PGPhone test expiring <expiring@example.org>" ed25519 cert 2y
  fpr="$(fpr_of expiring@example.org)"
  g --quick-add-key "$fpr" cv25519 encr 1y
  g --armor --export "$fpr" > "$dir/cert.asc"

  # Revoked with the certificate GnuPG creates at key generation.
  dir="$out/revoked"; mkdir -p "$dir"
  g --quick-generate-key "PGPhone test revoked <revoked@example.org>" ed25519 cert never
  fpr="$(fpr_of revoked@example.org)"
  g --quick-add-key "$fpr" cv25519 encr never
  sed 's/^:-----BEGIN/-----BEGIN/' "$home/openpgp-revocs.d/$fpr.rev" | g --import
  g --armor --export "$fpr" > "$dir/cert.asc"

  # Two encryption keys (the newest must be chosen) and a signature from another key, as keys
  # from other people often have. No encryption flag on the primary key.
  dir="$out/certified"; mkdir -p "$dir"
  g --quick-generate-key "PGPhone test certified <certified@example.org>" ed25519 cert never
  fpr="$(fpr_of certified@example.org)"
  g --quick-add-key "$fpr" cv25519 encr never
  sleep 2
  g --quick-add-key "$fpr" cv25519 encr never
  g --quick-add-uid "$fpr" "Andre navn <andre@example.org>"
  other="$(fpr_of rsa2048@example.org)"
  g --default-key "$other" --yes --quick-sign-key "$fpr"
  g --armor --export "$fpr" > "$dir/cert.asc"
  g --armor --export-secret-keys "$fpr" > "$dir/secret.asc"
  g --list-keys --with-colons --with-subkey-fingerprint "$fpr" \
    | awk -F: '/^fpr:/ {print $10}' > "$dir/fingerprints.txt"
}

# Signing-capable keys, for signing and verification. Each directory is named sign-<algorithm>.
# signed.asc is encrypted to the key itself and signed by it, clearsigned.asc is a cleartext
# signature, and other-signed.asc is signed by sign-ed25519 and encrypted to the key.
# sign-rsa2048/signed-only-name.gpg is only signed, with the file name "../../etc/passwd".
make_sign() { # name, primary key and usage, optional signing subkey, encryption subkey
  local name="sign-$1" dir="$out/sign-$1" uid="PGPhone test sign-$1 <sign-$1@example.org>" fpr
  mkdir -p "$dir"
  g --quick-generate-key "$uid" "$2" "$3" never
  fpr="$(fpr_of "sign-$1@example.org")"
  if [ -n "$4" ]; then g --quick-add-key "$fpr" "$4" sign never; fi
  g --quick-add-key "$fpr" "$5" encr never
  g --armor --export "$fpr" > "$dir/cert.asc"
  g --armor --export-secret-keys "$fpr" > "$dir/secret.asc"
  g --list-keys --with-colons --with-subkey-fingerprint "$fpr" \
    | awk -F: '/^fpr:/ {print $10}' > "$dir/fingerprints.txt"
  printf 'Signert av %s: æøå\nlinje to\n' "$name" > "$dir/plain.txt"
  g --armor --trust-model always --local-user "$fpr" --recipient "$fpr" --output - \
    --sign --encrypt "$dir/plain.txt" > "$dir/signed.asc"
  g --show-session-key --decrypt "$dir/signed.asc" 2>&1 >/dev/null \
    | sed -n "s/.*session key: '\(.*\)'.*/\1/p" > "$dir/session_key.txt"
  test -s "$dir/session_key.txt"
  g --local-user "$fpr" --output - --clearsign "$dir/plain.txt" > "$dir/clearsigned.asc"
}

make_signing() {
  local fpr other
  make_sign ed25519 ed25519 cert ed25519 cv25519
  make_sign rsa2048 rsa2048 sign,cert "" rsa2048
  make_sign rsa4096 rsa4096 sign,cert "" rsa4096
  make_sign nistp256 nistp256 sign,cert "" nistp256
  make_sign nistp384 nistp384 sign,cert "" nistp384
  # Signed by another key (sign-ed25519), encrypted to sign-rsa2048.
  fpr="$(fpr_of sign-rsa2048@example.org)"
  other="$(fpr_of sign-ed25519@example.org)"
  g --armor --trust-model always --local-user "$other" --recipient "$fpr" --output - \
    --sign --encrypt "$out/sign-rsa2048/plain.txt" > "$out/sign-rsa2048/other-signed.asc"
  g --show-session-key --decrypt "$out/sign-rsa2048/other-signed.asc" 2>&1 >/dev/null \
    | sed -n "s/.*session key: '\(.*\)'.*/\1/p" > "$out/sign-rsa2048/other-session_key.txt"
  test -s "$out/sign-rsa2048/other-session_key.txt"
  # Only signed (binary, not encrypted), with a file name that tries to escape the directory.
  printf 'innhold' | g --local-user "$fpr" --set-filename ../../etc/passwd --output - --sign \
    > "$out/sign-rsa2048/signed-only-name.gpg"
  test -s "$out/sign-rsa2048/signed-only-name.gpg"
}

# Signature time versus key validity (sign-lifecycle). Made with a faked system time:
# - old-sig-expired-subkey.asc: signed by a subkey that expired afterwards (valid)
# - revoked-subkey.asc: signed by a subkey that was later revoked (invalid with cert.asc,
#   valid with cert-before-revoke.asc)
# - future.asc: dated 50 years in the future (invalid)
make_lifecycle() {
  local dir="$out/sign-lifecycle" uid="PGPhone test lifecycle <lifecycle@example.org>"
  local now t0 fpr s2
  mkdir -p "$dir"
  now="$(date +%s)"
  t0=$((now - 3 * 365 * 86400))
  printf 'Signert av lifecycle: æøå\n' > "$dir/plain.txt"
  g --faked-system-time "${t0}!" --quick-generate-key "$uid" ed25519 cert never
  fpr="$(fpr_of lifecycle@example.org)"
  g --faked-system-time "${t0}!" --quick-add-key "$fpr" ed25519 sign 1y
  g --faked-system-time "$((t0 + 30 * 86400))!" --local-user "$fpr" --output - \
    --clearsign "$dir/plain.txt" > "$dir/old-sig-expired-subkey.asc"
  g --quick-add-key "$fpr" ed25519 sign never
  s2="$(g --list-keys --with-colons --with-subkey-fingerprint "$fpr" | awk -F: '/^fpr:/ {f=$10} END {print f}')"
  g --local-user "$s2!" --output - --clearsign "$dir/plain.txt" > "$dir/revoked-subkey.asc"
  g --faked-system-time "$((now + 50 * 365 * 86400))!" --local-user "$s2!" --output - \
    --clearsign "$dir/plain.txt" > "$dir/future.asc"
  g --armor --export "$fpr" > "$dir/cert-before-revoke.asc"
  # Subkey number 2 (s2) is revoked: reason 0, no description.
  printf 'key 2\nrevkey\ny\n0\n\ny\nsave\n' \
    | g --command-fd 0 --status-fd 2 --edit-key "$fpr" 2>/dev/null
  g --armor --export "$fpr" > "$dir/cert.asc"
  printf '%s\n%s\n' "$fpr" "$s2" > "$dir/fingerprints.txt"
}

# Copies of one key at different times (merge), for merge_certificates:
# - cert-old.asc: one user ID and one encryption subkey
# - cert-new-subkey.asc: cert-old.asc plus a newer encryption subkey
# - cert-new-uid.asc: cert-old.asc plus a user ID
# - cert-revoked.asc: cert-old.asc plus a revocation of the whole key
make_merge() {
  local dir="$out/merge" fpr copy
  mkdir -p "$dir"
  g --quick-generate-key "PGPhone test merge <merge@example.org>" ed25519 cert never
  fpr="$(fpr_of merge@example.org)"
  g --quick-add-key "$fpr" cv25519 encr never
  g --armor --export "$fpr" > "$dir/cert-old.asc"
  sleep 2
  # Each change is made in its own copy of the keyring, so the copies differ in one thing only.
  for change in new-subkey new-uid revoked; do
    copy="$(mktemp -d)"
    cp -r "$home/." "$copy/"
    rm -f "$copy"/S.*
    c() { gpg --homedir "$copy" --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
    case "$change" in
      new-subkey) c --quick-add-key "$fpr" cv25519 encr never ;;
      new-uid) c --quick-add-uid "$fpr" "Second name <second@example.org>" ;;
      revoked) sed 's/^:-----BEGIN/-----BEGIN/' "$copy/openpgp-revocs.d/$fpr.rev" | c --import ;;
    esac
    c --armor --export "$fpr" > "$dir/cert-$change.asc"
    gpgconf --homedir "$copy" --kill all 2>/dev/null || true
    rm -rf "$copy"
  done
}

# Signatures with weak hashes (sign-weak): the same text signed with MD5, SHA-1 and SHA-256.
make_weak() {
  local dir="$out/sign-weak" fpr hash
  mkdir -p "$dir"
  g --quick-generate-key "PGPhone test weak <weak@example.org>" rsa2048 sign,cert never
  fpr="$(fpr_of weak@example.org)"
  g --armor --export "$fpr" > "$dir/cert.asc"
  printf 'Signed with a weak hash\n' > "$dir/plain.txt"
  for hash in MD5 SHA1 SHA256; do
    g --allow-weak-digest-algos --digest-algo "$hash" --local-user "$fpr" --output - \
      --clearsign "$dir/plain.txt" > "$dir/clearsigned-$hash.asc"
    g --allow-weak-digest-algos --digest-algo "$hash" --local-user "$fpr" --output - \
      --armor --sign "$dir/plain.txt" > "$dir/signed-$hash.asc"
  done
}

# "scripts/make-fixtures.sh signing" regenerates only the signing keys and leaves the other
# fixtures alone. "lifecycle" regenerates only sign-lifecycle, "merge" and "weak" only those.
mkdir -p "$out"
if [ "${1:-}" = merge ]; then
  rm -rf "$out/merge"
  make_merge
  echo "wrote $out/merge"
  exit 0
fi
if [ "${1:-}" = weak ]; then
  rm -rf "$out/sign-weak"
  make_weak
  echo "wrote $out/sign-weak"
  exit 0
fi
if [ "${1:-}" = lifecycle ]; then
  rm -rf "$out/sign-lifecycle"
  make_lifecycle
  echo "wrote $out/sign-lifecycle"
  exit 0
fi
if [ "${1:-}" = signing ]; then
  find "$out" -mindepth 1 -maxdepth 1 -type d -name 'sign-*' -exec rm -rf {} +
  make_signing
  make_lifecycle
  make_weak
  echo "wrote signing fixtures in $out"
  exit 0
fi
find "$out" -mindepth 1 -maxdepth 1 -type d -exec rm -rf {} +
make rsa2048 rsa2048 rsa2048
make cv25519 ed25519 cv25519
make nistp384 nistp384 nistp384
make_validity
make_signing
make_lifecycle
make_merge
make_weak
echo "wrote $out"
