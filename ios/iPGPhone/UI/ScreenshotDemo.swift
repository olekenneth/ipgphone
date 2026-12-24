#if DEBUG
import Foundation

/// Demo data for App Store screenshots. DEBUG builds only: the release binary has neither
/// the switch nor the keys.
///
/// With the launch argument `-screenshots` (set by iPGPhoneUITests) the app uses an empty,
/// temporary directory and its own settings instead of the App Group, and fills them with
/// fictional public keys. The private keys no longer exist; they were made with GnuPG only
/// to get valid public keys and an encrypted message. Real keys, the Keychain and the App
/// Group are not touched.
enum ScreenshotDemo {
    static var isActive: Bool { ProcessInfo.processInfo.arguments.contains("-screenshots") }

    /// Ola Nordmann, the user's "own" key.
    static let ownFingerprint = "E9BEAAEB454903590F5CDF3D3855E2FC4FB53938"
    /// Kari Nordmann, selected as recipient in Encrypt.
    static let selectedFingerprint = "ADA4E9ACA8AFD0BF1F2835F7A18C24E4475B4D3C"
    /// Keys shown as verified.
    static let verifiedFingerprints = [
        "ADA4E9ACA8AFD0BF1F2835F7A18C24E4475B4D3C",
        "803FE0519613DDF32C93EA109DE61E13943C312C",
    ]

    /// Sets up the storage. Called in `IPGPhoneApp.init` before `KeyStore` is created.
    static func prepare() {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("ScreenshotKeys", isDirectory: true)
        try? FileManager.default.removeItem(at: directory)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let suite = "no.pgphone.PGPhone.screenshots"
        let defaults = UserDefaults(suiteName: suite) ?? .standard
        defaults.removePersistentDomain(forName: suite)
        AppLocation.overrideDirectory = directory
        AppLocation.overrideDefaults = defaults

        let storage = KeyStorage(directory: directory)
        for key in publicKeys { _ = try? storage.save(Data(key.utf8)) }
        for fingerprint in verifiedFingerprints { try? storage.setVerified(fingerprint, true) }
        let prefs = Preferences(defaults: defaults)
        prefs.ownKeyFingerprint = ownFingerprint
        prefs.selectedRecipients = [selectedFingerprint]
        prefs.recentRecipients = [selectedFingerprint]
    }

    /// Encrypted to Ola and Kari. Shown in Decrypt.
    static let message =
        """
        -----BEGIN PGP MESSAGE-----

        hF4DozxKryUoAcQSAQdAbI5dWBWTwjixmkFAAtuJc/0WVB2XF729qLaiHu/PyzMw
        /CAvaJkYHvpNiHaQeqKsUevWYj1ZwPLwn0zN61mre46aEurj0V6SFR2vm7n6plXr
        hF4DBGvS/PXZPd4SAQdArTA7aAQceRP2fwiUahku1fwXQR/sjSf5iYyuxkyGHxYw
        Pgl9bM7AzCqYkyoZGPVi/hsdL0tWyTfk/12w8RwpIjvbj0/MXCWhO8pDJSlhsVTB
        0pcB7sqxOsFs4l2GLRGawVeOViH8u1w80UufdW7388j1N7ONuT/EH2Lzutbqd3ZZ
        wD9WUriXBCdrvJp5IEiJe9t6WxUVt6yyr2LyEmDHcvYSpCuIP60Iz1GnOShTNgAO
        mV/ZMBZQ/0O5gBMHOjyqACpZy7j1LjZRYp6kRRGWWb7B7N6ORaNvdZDYYLwqfS3c
        pPpcpoHDD0BE
        =k5yW
        -----END PGP MESSAGE-----
        """

    static let publicKeys = [
        """
        -----BEGIN PGP PUBLIC KEY BLOCK-----

        mDMEayhNQRYJKwYBBAHaRw8BAQdA8Xt6vIQdciyBTaDmFggWlkttjjtCtbwOyfhW
        oR+XmKG0Hk9sYSBOb3JkbWFubiA8b2xhQGV4YW1wbGUub3JnPoiQBBMWCAA4FiEE
        6b6q60VJA1kPXN89OFXi/E+1OTgFAmsoTUECGwMFCwkIBwIGFQoJCAsCBBYCAwEC
        HgECF4AACgkQOFXi/E+1OTix5wEAqTb32J/G0AkgAlx5l7BvI6qzv5Hr0jJ8YPOt
        H5Olr7sBANi+bnVcIoGeDFdErOzboiq0DGl/mKclllvTd25W4ZUBuDgEayhNQRIK
        KwYBBAGXVQEFAQEHQIHFIZAGkW6efp3VKhGwfMwACGDn7ZsCW+7IrMa8YX9oAwEI
        B4h4BBgWCAAgFiEE6b6q60VJA1kPXN89OFXi/E+1OTgFAmsoTUECGwwACgkQOFXi
        /E+1OThywgD5ATHGT74aXqSjBEJTiF0dDf80iJkE3XUemMqlY/lBbRMBAI+4rYK4
        GT+DfTRAVEACGuW4jNfNkXsHdJ1XPN+TMxgO
        =pyok
        -----END PGP PUBLIC KEY BLOCK-----
        """,
        """
        -----BEGIN PGP PUBLIC KEY BLOCK-----

        mDMEayhNQRYJKwYBBAHaRw8BAQdAPaATfp8wdbMA+6PlW/nYFMzIO7It2p1Q8zYf
        DLzhV5O0IEthcmkgTm9yZG1hbm4gPGthcmlAZXhhbXBsZS5vcmc+iJAEExYIADgW
        IQStpOmsqK/Qvx8oNfehjCTkR1tNPAUCayhNQQIbAwULCQgHAgYVCgkICwIEFgID
        AQIeAQIXgAAKCRChjCTkR1tNPJeDAP9qNSQfXsx02VGWwm1nrWLTjp804j1+MQbJ
        CwUS2uz4DwD/TBicjeLm6MJN0iMWEGpsH2Xw7ISYuekjze4rZ4cpcgK4OARrKE1C
        EgorBgEEAZdVAQUBAQdAGUYT08KOtP8Hh1Aeh/P50B6MrKW+mbKWu0fgD9WlJnUD
        AQgHiHgEGBYIACAWIQStpOmsqK/Qvx8oNfehjCTkR1tNPAUCayhNQgIbDAAKCRCh
        jCTkR1tNPO6qAQC3ByuhUp/PXaIXFLESrFNWTCFZpxF8Td78sZJtbY4dogD8DXnI
        6a7YezCIyNe+dc80bXCHR8B1IhEchNMk7U4JWg8=
        =PrwM
        -----END PGP PUBLIC KEY BLOCK-----
        """,
        """
        -----BEGIN PGP PUBLIC KEY BLOCK-----

        mDMEayhNQhYJKwYBBAHaRw8BAQdAx0i6qWbzMs6pUALjBDNwJzC0rTJ/h502ppXG
        DDUx1pe0IEluZ3JpZCBCZXJnIDxpbmdyaWRAZXhhbXBsZS5jb20+iJAEExYIADgW
        IQR3xskQ2LXqcsdMmiE07j2hUa2M3gUCayhNQgIbAwULCQgHAgYVCgkICwIEFgID
        AQIeAQIXgAAKCRA07j2hUa2M3jG6AP9+YEODiIQjUwWHWHcHr/bmY7PgqbrhK+c+
        sJrqHsSq8QD/eGfpB8VbpJLMjTv2zD9rewdUcrsJBbqSjZfyH5TTLAS4OARrKE1C
        EgorBgEEAZdVAQUBAQdABlt/owP+y/n2Xous8bCEpf7Bgrq2L496rxkTYVKE5lQD
        AQgHiHgEGBYIACAWIQR3xskQ2LXqcsdMmiE07j2hUa2M3gUCayhNQgIbDAAKCRA0
        7j2hUa2M3rYrAQCCRdY4qSuNO+gdG8M8XvxiHQxoWzcFDnJd9BdRqj3XuAD/U1FZ
        UwnhcpIRdfqLKGFB5goav1t104d0+VK7t6ohUgw=
        =uJH5
        -----END PGP PUBLIC KEY BLOCK-----
        """,
        """
        -----BEGIN PGP PUBLIC KEY BLOCK-----

        mDMEayhNQhYJKwYBBAHaRw8BAQdAwXW0eDKFN6OG2AXJbljAFAPsNlPq3YTSkk5M
        0qlDQgK0HkxhcnMgSGFuc2VuIDxsYXJzQGV4YW1wbGUubmV0PoiQBBMWCAA4FiEE
        HPuUih3NlXds7oIdGsSUW82SHJ8FAmsoTUICGwMFCwkIBwIGFQoJCAsCBBYCAwEC
        HgECF4AACgkQGsSUW82SHJ820AD+Mrfo1dF9gtropl3FP85wyx19/SuL8rIjQGw/
        meM3pZ4A/1Cv2AeysjXh9HGmIF9Tq0KNlYQgQVkj1fnsbwWdX8IGuDgEayhNQhIK
        KwYBBAGXVQEFAQEHQMcIUeg3S5G9mETTqEiGIP8WFzf5AyImx5gs/84ksnJLAwEI
        B4h4BBgWCAAgFiEEHPuUih3NlXds7oIdGsSUW82SHJ8FAmsoTUICGwwACgkQGsSU
        W82SHJ8A1wEA8048ZwBBUYoyCqCaPYKzfeXBxS/0Hc9UHIp8j3bJ0tYA/jGl8nNl
        WYANc5ZZMUxXIuRYFKlZv720KQ6mZ0PtVMYF
        =04Zt
        -----END PGP PUBLIC KEY BLOCK-----
        """,
        """
        -----BEGIN PGP PUBLIC KEY BLOCK-----

        mDMEayhNQhYJKwYBBAHaRw8BAQdAOJFPB2BrwdhTY3uroXhJt7QFTCqp+Ho3ZKMh
        pt8Ms4O0JFNlY3VyaXR5IFRlYW0gPHNlY3VyaXR5QGV4YW1wbGUuY29tPoiQBBMW
        CAA4FiEEgD/gUZYT3fMsk+oQneYeE5Q8MSwFAmsoTUICGwMFCwkIBwIGFQoJCAsC
        BBYCAwECHgECF4AACgkQneYeE5Q8MSxsrAD/WX/lixZdXXv7qVca5FKFQ0PwAbcv
        T8WXJ6MIDCFFKicBAMUNTJ0lEJ3/4ZMOPFWoN6sxbMXhz4anuUWlS2VbpqMEuDgE
        ayhNQhIKKwYBBAGXVQEFAQEHQIKMIK1o8/fpMIyu6n9+JIL2Sl4DJKrMeVuO9cwZ
        CGBxAwEIB4h4BBgWCAAgFiEEgD/gUZYT3fMsk+oQneYeE5Q8MSwFAmsoTUICGwwA
        CgkQneYeE5Q8MSy8CQEAkmNsZ/x0QqJQwE9cL5iJO5nJOZxTUO67BlVUBaMgmqEA
        /jg/oRrVQRKBCw7qMlamPzf96AQnq4moxRba8r2gwk8L
        =LIkx
        -----END PGP PUBLIC KEY BLOCK-----
        """,
    ]
}
#endif
