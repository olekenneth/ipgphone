# iPGPhone – Support

iPGPhone decrypts and signs OpenPGP messages with the key on a YubiKey (NFC or USB-C), and
encrypts to saved public keys.

**Getting started**
1. Open **Keys → Read YubiKey** and hold the YubiKey against the top of your iPhone (or plug it
   into the USB-C port). Reading uses no PIN attempts.
2. Import the matching public key (the YubiKey does not store it): from a file, from
   keys.openpgp.org, or from the address stored on the card. Check the fingerprint, turn on **Use as
   my key** if the key is yours, and tap **Import**.
3. Paste a message in **Decrypt**, enter the PIN and hold the YubiKey to the phone.

No YubiKey? Create a key in the phone's Secure Enclave under **Keys → Add → Create key**. It
cannot be moved or backed up.

**Common problems**
- *Wrong PIN*: the app shows how many attempts are left. After three wrong attempts the PIN is
  blocked and must be unlocked with the PUK/admin PIN, for example with `ykman openpgp` on a
  computer.
- *NFC does not find the key*: hold the YubiKey flat against the top of the back and wait for the
  vibration.
- *Touch required*: the key requires touch; tap the contact while holding it to the phone
  or while it is plugged in.

- *Third-party keyboards are missing*: they are turned off in the app, because they can see what
  you type.

**Contact:** open an issue under [Issues](https://github.com/olekenneth/ipgphone/issues).
