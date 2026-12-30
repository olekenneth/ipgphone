import Foundation

/// The decrypted text as a quote in a reply, in the style of plain-text email (RFC 3676):
/// every line starts with `>`.
///
/// The quote is plaintext on its way out again, so it is only made when the user asks for it
/// ("Reply with quote"), it is put in the draft where it can be read and edited, and it never
/// goes to recipients the user did not choose for this reply (see `recipients`).
enum ReplyQuote {
    /// The longest text that is offered as a quote. A draft is edited in a text view, which
    /// does not cope with very long texts.
    static let maxBytes = 100_000

    /// Whether "Reply with quote" is offered for `text`.
    static func canQuote(_ text: String) -> Bool {
        text.utf8.count <= maxBytes && text.contains { !$0.isWhitespace }
    }

    /// `text` with `> ` in front of every line. Empty lines become `>` alone, and lines that are
    /// already quoted get one more `>` without a space, so the levels stay readable. Empty lines
    /// before and after the text are dropped. `nil` when there is nothing to quote.
    static func quote(_ text: String) -> String? {
        guard canQuote(text) else { return nil }
        var lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        while let first = lines.first, first.allSatisfy(\.isWhitespace) { lines.removeFirst() }
        while let last = lines.last, last.allSatisfy(\.isWhitespace) { lines.removeLast() }
        return lines.map { line -> String in
            if line.allSatisfy(\.isWhitespace) { return ">" }
            return line.hasPrefix(">") ? ">" + line : "> " + line
        }.joined(separator: "\n")
    }

    /// The draft a reply with a quote starts with: room for the answer first, then the quote.
    static func draft(quoting text: String) -> String? {
        quote(text).map { "\n\n" + $0 }
    }

    /// Who a reply is encrypted to when it starts. With a valid, known signer it is the signer
    /// alone. Without one, a reply with a quote starts with nobody, so the plaintext in it
    /// cannot go to whoever happened to be selected for an earlier message; a reply without a
    /// quote keeps the selection.
    static func recipients(signer: String?, quoting: Bool, selected: Set<String>) -> Set<String> {
        if let signer { return [signer] }
        return quoting ? [] : selected
    }
}
