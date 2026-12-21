import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Fetches public keys over HTTPS: from the URL on the card or from keys.openpgp.org.
enum KeyFetcher {
    enum FetchError: Error, Equatable {
        /// Not an HTTPS address.
        case invalidAddress
        /// The server has no key for the query.
        case notFound
        case http(Int)
        case tooLarge
    }

    /// Upper limit for a response. A public key is rarely more than a few tens of kilobytes.
    static let maxBytes = 2_000_000

    /// Only HTTPS is accepted, so the key cannot be swapped on the way.
    static func url(from text: String) throws -> URL {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), url.scheme?.lowercased() == "https", url.host != nil
        else { throw FetchError.invalidAddress }
        return url
    }

    /// Lookup on keys.openpgp.org. `query` is a fingerprint, a key ID or an email address.
    /// Returns `nil` when the text is none of these.
    static func keyserverURL(query: String) -> URL? {
        let base = "https://keys.openpgp.org/vks/v1/"
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        var hex = trimmed.replacingOccurrences(of: " ", with: "").uppercased()
        if hex.hasPrefix("0X") { hex.removeFirst(2) }
        let isHex = !hex.isEmpty && hex.allSatisfy { $0.isHexDigit && $0.isASCII }
        if isHex && (hex.count == 40 || hex.count == 64) {
            return URL(string: base + "by-fingerprint/" + hex)
        }
        if isHex && hex.count == 16 {
            return URL(string: base + "by-keyid/" + hex)
        }
        if trimmed.contains("@"), !trimmed.contains(" "),
            let email = trimmed.addingPercentEncoding(withAllowedCharacters: .alphanumerics)
        {
            return URL(string: base + "by-email/" + email)
        }
        return nil
    }

    /// The URLs for a WKD lookup of `email`: advanced method first, then direct. `nil` when
    /// the text is not an email address.
    static func wkdURLs(email: String) -> [URL]? {
        guard let urls = try? wkdUrls(email: email) else { return nil }
        return [urls.advanced, urls.direct].compactMap(URL.init(string:))
    }

    /// Looks up `email` in the domain's Web Key Directory. Tries the advanced URL first and
    /// the direct one if the first gives nothing. Returns only keys with a user ID that has the
    /// address, so the domain cannot hand out an arbitrary key.
    static func lookupWKD(
        email: String,
        fetch: (URL) async throws -> Data = { try await KeyFetcher.fetch($0) }
    ) async throws -> [CertificateInfo] {
        guard let urls = wkdURLs(email: email) else { throw FetchError.invalidAddress }
        var lastError: Error = FetchError.notFound
        for url in urls {
            do {
                let data = try await fetch(url)
                let keys = try parseCertificates(data: data).filter {
                    has(email: email, in: $0)
                }
                if !keys.isEmpty { return keys }
                lastError = FetchError.notFound
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// Whether one of the key's user IDs has the email address, ignoring case. Accepts both
    /// "Name <address>" and a bare address.
    static func has(email: String, in key: CertificateInfo) -> Bool {
        let wanted = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return key.userIds.contains { userID in
            address(in: userID)?.lowercased() == wanted
        }
    }

    /// The email address in a user ID.
    static func address(in userID: String) -> String? {
        if let open = userID.lastIndex(of: "<"),
            let close = userID[open...].firstIndex(of: ">")
        {
            let inner = userID[userID.index(after: open)..<close]
            return inner.contains("@") ? String(inner) : nil
        }
        let trimmed = userID.trimmingCharacters(in: .whitespaces)
        return trimmed.contains("@") && !trimmed.contains(" ") ? trimmed : nil
    }

    static func fetch(_ url: URL, session: URLSession = .shared) async throws -> Data {
        guard url.scheme?.lowercased() == "https" else { throw FetchError.invalidAddress }
        var request = URLRequest(url: url)
        request.timeoutInterval = 20
        let (data, response) = try await session.data(for: request)
        if let http = response as? HTTPURLResponse {
            switch http.statusCode {
            case 200..<300: break
            case 404: throw FetchError.notFound
            default: throw FetchError.http(http.statusCode)
            }
        }
        guard data.count <= maxBytes else { throw FetchError.tooLarge }
        return data
    }
}
