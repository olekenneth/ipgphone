import MessageUI
import SwiftUI

/// The Mail compose sheet with recipients and body filled in. Only shown when
/// `MailComposer.canSend` is true.
struct MailComposer: UIViewControllerRepresentable {
    let recipients: [String]
    let body: String
    let onFinish: () -> Void

    static var canSend: Bool { MFMailComposeViewController.canSendMail() }

    func makeCoordinator() -> Coordinator { Coordinator(onFinish: onFinish) }

    func makeUIViewController(context: Context) -> MFMailComposeViewController {
        let controller = MFMailComposeViewController()
        controller.mailComposeDelegate = context.coordinator
        controller.setToRecipients(recipients)
        controller.setMessageBody(body, isHTML: false)
        return controller
    }

    func updateUIViewController(_ controller: MFMailComposeViewController, context: Context) {}

    final class Coordinator: NSObject, MFMailComposeViewControllerDelegate {
        let onFinish: () -> Void

        init(onFinish: @escaping () -> Void) {
            self.onFinish = onFinish
        }

        func mailComposeController(
            _ controller: MFMailComposeViewController, didFinishWith result: MFMailComposeResult,
            error: Error?
        ) {
            onFinish()
        }
    }
}

/// The Messages compose sheet (iMessage/SMS) with the armored message as an `.asc` attachment.
/// The share sheet does not always offer Messages for `.asc` files, so this is a separate path.
/// Only shown when `MessageComposer.canSend` is true.
struct MessageComposer: UIViewControllerRepresentable {
    let armored: String
    let onFinish: () -> Void

    static var canSend: Bool {
        MFMessageComposeViewController.canSendText()
            && MFMessageComposeViewController.canSendAttachments()
    }

    func makeCoordinator() -> Coordinator { Coordinator(onFinish: onFinish) }

    func makeUIViewController(context: Context) -> MFMessageComposeViewController {
        let controller = MFMessageComposeViewController()
        controller.messageComposeDelegate = context.coordinator
        // The app's own type when Messages accepts it, otherwise plain text. The file name is the
        // same, so the recipient gets an `.asc` file either way.
        let type =
            TemporaryFiles.messageTypes.first {
                MFMessageComposeViewController.isSupportedAttachmentUTI($0)
            } ?? TemporaryFiles.messageTypes.last ?? "public.plain-text"
        let attached = controller.addAttachmentData(
            Data(armored.utf8), typeIdentifier: type, filename: TemporaryFiles.messageName)
        // If the attachment is not accepted, the message is sent as text instead of an empty sheet.
        if !attached { controller.body = armored }
        return controller
    }

    func updateUIViewController(_ controller: MFMessageComposeViewController, context: Context) {}

    final class Coordinator: NSObject, MFMessageComposeViewControllerDelegate {
        let onFinish: () -> Void

        init(onFinish: @escaping () -> Void) {
            self.onFinish = onFinish
        }

        func messageComposeViewController(
            _ controller: MFMessageComposeViewController, didFinishWith result: MessageComposeResult
        ) {
            onFinish()
        }
    }
}
