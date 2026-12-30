//! Merging two copies of the same key: nothing valid is lost, and nothing unsigned gets in.

use pgp::{
    composed::{ArmorOptions, Deserializable, SignedPublicKey},
    types::KeyDetails,
};
use ipgphone_core::*;

fn fixture(name: &str, file: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/gnupg/{name}/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn copy(name: &str) -> String {
    fixture("merge", &format!("cert-{name}.asc"))
}

fn info(armored: &str) -> CertificateInfo {
    parse_certificate(armored.as_bytes().to_vec()).unwrap()
}

fn merged(a: &str, b: &str) -> CertificateInfo {
    info(&merge_certificates(a.into(), b.into()).unwrap())
}

fn armor(cert: &SignedPublicKey) -> String {
    cert.to_armored_string(ArmorOptions::default()).unwrap()
}

fn read(armored: &str) -> SignedPublicKey {
    SignedPublicKey::from_string(armored).unwrap().0
}

#[test]
fn an_old_copy_cannot_undo_a_revocation() {
    let (old, revoked) = (copy("old"), copy("revoked"));
    assert!(!info(&old).revoked);
    for result in [merged(&revoked, &old), merged(&old, &revoked)] {
        assert!(result.revoked);
        assert_eq!(result.encryption_fingerprint, None);
    }
}

#[test]
fn an_old_copy_cannot_undo_a_subkey_revocation() {
    let before = fixture("sign-lifecycle", "cert-before-revoke.asc");
    let after = fixture("sign-lifecycle", "cert.asc");
    let revoked = |c: &CertificateInfo| c.subkeys.iter().filter(|s| s.revoked).count();
    assert_eq!(revoked(&info(&before)), 0);
    assert_eq!(revoked(&merged(&after, &before)), 1);
    assert_eq!(revoked(&merged(&before, &after)), 1);
}

#[test]
fn a_new_subkey_is_added_and_kept() {
    let (old, new) = (copy("old"), copy("new-subkey"));
    let newest = info(&new).encryption_fingerprint;
    assert_ne!(info(&old).encryption_fingerprint, newest);
    for result in [merged(&old, &new), merged(&new, &old)] {
        assert_eq!(result.subkeys.len(), 2);
        assert_eq!(result.encryption_fingerprint, newest);
    }
}

#[test]
fn a_new_user_id_is_added_and_kept() {
    let (old, new) = (copy("old"), copy("new-uid"));
    for result in [merged(&old, &new), merged(&new, &old)] {
        assert_eq!(result.user_ids.len(), 2);
        assert!(result.user_ids.contains(&"Second name <second@example.org>".to_string()));
    }
}

/// Someone adds their own user ID, subkey and a stranger's signatures to a copy of the key,
/// without being able to sign with its primary key.
#[test]
fn parts_the_primary_key_has_not_signed_are_dropped() {
    let old = copy("old");
    let stranger = read(&fixture("cv25519", "cert.asc"));
    let mut forged = read(&old);
    forged.details.users.extend(stranger.details.users.clone());
    forged.public_subkeys.extend(stranger.public_subkeys.clone());
    let revoked = read(&fixture("revoked", "cert.asc"));
    forged
        .details
        .revocation_signatures
        .extend(revoked.details.revocation_signatures.clone());
    let forged = armor(&forged);

    for result in [
        merge_certificates(old.clone(), forged.clone()).unwrap(),
        merge_certificates(forged, old.clone()).unwrap(),
    ] {
        let cert = read(&result);
        assert_eq!(cert.details.users.len(), 1);
        assert_eq!(cert.public_subkeys.len(), 1);
        assert!(cert.details.revocation_signatures.is_empty());
        assert_eq!(info(&result).encryption_fingerprint, info(&old).encryption_fingerprint);
    }
}

#[test]
fn signatures_from_others_are_dropped_and_merging_again_changes_nothing() {
    let certified = fixture("certified", "cert.asc");
    let once = merge_certificates(certified.clone(), certified.clone()).unwrap();
    let count = |armored: &str| -> usize {
        read(armored).details.users.iter().map(|u| u.signatures.len()).sum()
    };
    assert!(count(&once) < count(&certified));
    assert_eq!(info(&once).user_ids, info(&certified).user_ids);
    assert_eq!(info(&once).subkeys, info(&certified).subkeys);
    assert_eq!(merge_certificates(once.clone(), certified).unwrap(), once);
}

#[test]
fn different_keys_are_not_merged() {
    let other = fixture("cv25519", "cert.asc");
    assert_ne!(
        read(&other).primary_key.fingerprint(),
        read(&copy("old")).primary_key.fingerprint()
    );
    assert!(matches!(
        merge_certificates(copy("old"), other),
        Err(CoreError::InvalidInput { .. })
    ));
}
