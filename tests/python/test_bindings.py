"""End-to-end test of the UniFFI bindings.

Run by scripts/test-python-bindings.sh, which generates `ipgphone_core.py` and puts the library
next to it. The card's response is computed here from the session key GnuPG reported, independently
of the Rust code: for RSA the card responds with "algorithm || session key || checksum".
"""

import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, sys.argv[1])
import ipgphone_core as core  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / "core/tests/fixtures/gnupg"


def fixture(name: str, file: str) -> str:
    return (FIXTURES / name / file).read_text(encoding="utf-8")


def main() -> None:
    assert core.core_version() == "0.1.0"

    # APDUs, byte for byte per the specification.
    assert core.select_openpgp_apdu() == bytes.fromhex("00A4040006D2760001240100")
    assert core.get_data_apdu(core.CardDataObject.APPLICATION_RELATED_DATA) == bytes.fromhex("00CA006E00")
    assert core.verify_pw1_apdu(b"123456") == bytes.fromhex("0020008206313233343536")

    # Status words as an enum with data.
    response = core.parse_response(bytes.fromhex("AABB612C"))
    assert response.data == bytes.fromhex("AABB")
    assert response.sw == 0x612C
    assert response.status == core.CardStatus.MORE_DATA(remaining=0x2C), response.status

    # Errors arrive as exceptions.
    try:
        core.verify_pw1_apdu(b"123")
    except core.CoreError.InvalidInput:
        pass
    else:
        raise AssertionError("a too-short PIN should have raised InvalidInput")

    # The full decryption for the RSA fixture.
    cert = fixture("rsa2048", "cert.asc")
    message = fixture("rsa2048", "message.asc")

    request = core.inspect_message(message.encode(), cert)
    assert request.algorithm == core.DecryptAlgorithm.RSA
    assert len(request.key_fingerprint) == 40
    assert len(request.decipher_data) == 257 and request.decipher_data[0] == 0

    apdus = core.decipher_apdus(request.decipher_data, core.ApduFraming.CHAINED)
    assert [a[0] for a in apdus] == [0x10, 0x00]
    assert b"".join(a[5 : 5 + a[4]] for a in apdus) == request.decipher_data

    algorithm, key_hex = fixture("rsa2048", "session_key.txt").strip().split(":")
    key = bytes.fromhex(key_hex)
    card_response = bytes([int(algorithm)]) + key + (sum(key) & 0xFFFF).to_bytes(2, "big")

    result = core.finish_decrypt(message.encode(), cert, card_response, [cert])
    assert result.plaintext.decode("utf-8") == fixture("rsa2048", "plain.txt")
    assert result.signature == core.SignatureStatus.NOT_SIGNED()
    assert result.file_name == "plain.txt"

    # A wrong card response gives DecryptionFailed.
    try:
        core.finish_decrypt(message.encode(), cert, bytes(35), [])
    except core.CoreError.DecryptionFailed:
        pass
    else:
        raise AssertionError("a wrong card response should have raised DecryptionFailed")

    # Public key import and encryption to two recipients.
    info = core.parse_certificate(cert.encode())
    assert info.algorithm == "RSA 2048" and not info.revoked and not info.expired
    assert info.encryption_fingerprint == request.key_fingerprint
    try:
        core.encrypt_message(b"x", [fixture("revoked", "cert.asc")])
    except core.CoreError.UnusableKey:
        pass
    else:
        raise AssertionError("a revoked key should have raised UnusableKey")

    text = "From iPGPhone to GnuPG: æøå\n"
    encrypted = core.encrypt_message(text.encode(), [cert, fixture("cv25519", "cert.asc")])
    assert core.inspect_message(encrypted.encode(), cert).key_fingerprint == request.key_fingerprint

    # GnuPG decrypts what the core encrypted, with each recipient's private key.
    if shutil.which("gpg"):
        for name in ("rsa2048", "cv25519"):
            with tempfile.TemporaryDirectory() as home:
                gpg = ["gpg", "--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback",
                       "--passphrase", ""]
                subprocess.run(gpg + ["--import", str(FIXTURES / name / "secret.asc")], check=True)
                out = subprocess.run(gpg + ["--decrypt"], input=encrypted.encode(), check=True,
                                     capture_output=True)
                subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], check=False)
                assert out.stdout.decode() == text, name
        print("ok: GnuPG decrypted the message from the core")
    else:
        print("skipped: gpg is not installed")

    # PIN for cards with KDF: 32-byte SHA-256 in VERIFY.
    kdf = bytes.fromhex("810103820108830400018 6A0".replace(" ", "")) + bytes.fromhex("84080102030405060708")
    assert core.kdf_enabled(kdf)
    assert len(core.verify_pw1_apdu_for_card(b"123456", kdf)) == 5 + 32
    assert core.verify_pw1_apdu_for_card(b"123456", b"") == core.verify_pw1_apdu(b"123456")

    print("ok: the UniFFI bindings work end to end")


main()
