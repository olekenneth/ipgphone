import XCTest

/// Takes the App Store screenshots in every language the app supports.
///
/// The app is launched with `-screenshots`, which exists only in DEBUG builds (see
/// `ScreenshotDemo`): it uses a separate store with fictional public keys and never touches real
/// keys. The simulator has neither NFC nor a Secure Enclave, so no screenshot shows card reading
/// or Face ID.
///
/// The test finds tabs by position and buttons by accessibility identifier, so it does not depend
/// on the language. The screenshots are attached to the test result (named
/// `<store language>-<nn>-<screen>`), and are also written as PNG files to the directory in the
/// environment variable `SCREENSHOT_DIR` when it is set
/// (`TEST_RUNNER_SCREENSHOT_DIR=… xcodebuild test`). See `scripts/screenshots.sh`.
final class ScreenshotTests: XCTestCase {
    private struct Language {
        /// The language the app is launched with.
        let code: String
        let locale: String
        /// The language code in App Store Connect, used as the directory name.
        let store: String
        /// The message typed in Encrypt.
        let text: String
    }

    private let languages = [
        Language(
            code: "en", locale: "en_US", store: "en-US",
            text: "Hi Kari! The cabin door code is 4711. Please delete this message once read."),
        Language(
            code: "nb", locale: "nb_NO", store: "no",
            text: "Hei Kari! Her er koden til hytta: 4711. Slett meldingen når du har lest den."),
        Language(
            code: "de", locale: "de_DE", store: "de-DE",
            text: "Hallo Kari! Der Code für die Hütte ist 4711. Bitte lösche die Nachricht danach."),
        Language(
            code: "fr", locale: "fr_FR", store: "fr-FR",
            text: "Salut Kari ! Le code du chalet est 4711. Supprime ce message après lecture."),
        Language(
            code: "es", locale: "es_ES", store: "es-ES",
            text: "¡Hola, Kari! El código de la cabaña es 4711. Borra este mensaje cuando lo leas."),
        Language(
            code: "it", locale: "it_IT", store: "it",
            text: "Ciao Kari! Il codice della baita è 4711. Cancella il messaggio dopo averlo letto."),
        Language(
            code: "pt-BR", locale: "pt_BR", store: "pt-BR",
            text: "Oi, Kari! O código da cabana é 4711. Apague esta mensagem depois de ler."),
        Language(
            code: "ru", locale: "ru_RU", store: "ru",
            text: "Привет, Кари! Код от домика: 4711. Удали это сообщение после прочтения."),
        Language(
            code: "zh-Hans", locale: "zh_CN", store: "zh-Hans",
            text: "嗨，Kari！小屋的门锁密码是 4711。看完后请删除这条消息。"),
        Language(
            code: "ja", locale: "ja_JP", store: "ja",
            text: "カリさん、山小屋の暗証番号は4711です。読んだらこのメッセージを削除してください。"),
        Language(
            code: "ko", locale: "ko_KR", store: "ko",
            text: "안녕하세요, Kari! 오두막 비밀번호는 4711이에요. 읽은 후 이 메시지를 삭제해 주세요."),
    ]

    override func setUp() {
        continueAfterFailure = false
    }

    func testScreenshots() throws {
        for language in languages {
            try capture(language)
        }
    }

    private func capture(_ language: Language) throws {
        let app = XCUIApplication()
        app.launchArguments = [
            "-screenshots",
            "-AppleLanguages", "(\(language.code))",
            "-AppleLocale", language.locale,
        ]
        app.launch()
        let tabs = app.tabBars.firstMatch
        XCTAssertTrue(tabs.waitForExistence(timeout: 10))
        // The tabs, in order: Decrypt, Encrypt, Keys (IPGPhoneApp).
        let decryptTab = tabs.buttons.element(boundBy: 0)
        let encryptTab = tabs.buttons.element(boundBy: 1)
        let keysTab = tabs.buttons.element(boundBy: 2)

        // 1. Decrypt with an encrypted message pasted in.
        decryptTab.tap()
        sleep(1)
        save(app, language, "01-decrypt")

        // 2. Encrypt with a recipient and text.
        encryptTab.tap()
        let field =
            app.textViews.firstMatch.exists ? app.textViews.firstMatch : app.textFields.firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText(language.text)
        let done = app.buttons["composer.done"]
        if done.waitForExistence(timeout: 2) { done.tap() }
        sleep(1)
        save(app, language, "02-encrypt")

        // 3. The result after encrypting (no YubiKey is needed without signing).
        let encryptButton = app.buttons["composer.encrypt"]
        if encryptButton.waitForExistence(timeout: 2), encryptButton.isEnabled {
            encryptButton.tap()
            sleep(2)
            save(app, language, "03-encrypted")
        }

        // 4. The key list.
        keysTab.tap()
        sleep(1)
        save(app, language, "04-keys")

        // 5. Details of a verified key.
        let kari = app.staticTexts["Kari Nordmann <kari@example.org>"]
        if kari.waitForExistence(timeout: 3) {
            kari.tap()
            sleep(1)
            save(app, language, "05-key-details")
        }

        app.terminate()
    }

    private func save(_ app: XCUIApplication, _ language: Language, _ name: String) {
        let screenshot = app.screenshot()
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = "\(language.store)-\(name)"
        attachment.lifetime = .keepAlways
        add(attachment)

        guard let dir = ProcessInfo.processInfo.environment["SCREENSHOT_DIR"], !dir.isEmpty else {
            return
        }
        let folder = URL(fileURLWithPath: dir).appendingPathComponent(language.store)
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try? screenshot.pngRepresentation.write(to: folder.appendingPathComponent("\(name).png"))
    }
}
