# iPGPhone – Privacy

*Last updated 23 December 2026*

iPGPhone does not collect personal data. The app has no account, no analytics, no ads and no
tracking, and the developer receives no data from it.

This policy covers the iPhone app and the Mac app. Nothing is synced between them.

**Stored on your device**
- Public keys you import and app settings (your own key, recent recipients, toggles), kept in
  the app's own storage and, on the iPhone, shared only with the app's share extension.
- Keys created on the device: the private keys stay in the Secure Enclave and cannot be exported.
- Your YubiKey PIN is not stored.
- Decrypted text is never written to disk. Decrypted files go to a temporary folder that is
  emptied when the iPhone app moves to the background, and on the Mac when you clear the message
  or quit the app.

**Network.** The app only goes online when you ask it to:
- Looking up a public key on keys.openpgp.org (the email address, fingerprint or key ID is sent
  there).
- Looking up a key via WKD (Web Key Directory) at the domain of the email address.
- Fetching from an https address you enter, or the address stored on your YubiKey.

These services are not run by the developer and have their own privacy policies.

**Clipboard, email and sharing.** Decrypted text you copy stays on this device and is removed
from the clipboard after 90 seconds. “Send as email” opens Mail with the encrypted message;
Mail sends it, not the app.

**Camera, Photos and Face ID** are used only when you start them: the camera to scan QR codes,
Photos to save decrypted images, and Face ID to confirm use of Secure Enclave keys. None of this
leaves the phone. The Mac app uses neither the camera nor Photos, and confirms with Touch ID or
your password.

**Contact:** see [support](support.md).
