# Test fixtures from GnuPG

Made by `scripts/make-fixtures.sh`. `secret.asc` holds throwaway private keys without a passphrase,
made only for the tests. They protect nothing and must never be used for anything else.

The `sign-*` directories hold signing-capable keys (RSA 2048/4096, Ed25519 with a separate signing
subkey, NIST P-256/P-384), with messages GnuPG has signed. `scripts/make-fixtures.sh signing`
regenerates only those and leaves the rest alone.
