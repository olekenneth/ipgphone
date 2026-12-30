import XCTest

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

@testable import iPGPhone

/// Answers requests without a network. `served` counts the bytes that were handed out.
private final class FakeServer: URLProtocol {
    static var status = 200
    static var headers = [String: String]()
    static var chunk = Data()
    static var chunks = 1
    static var served = 0

    private var stopped = false

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() { stopped = true }

    override func startLoading() {
        guard let url = request.url, let client else { return }
        let response = HTTPURLResponse(
            url: url, statusCode: Self.status, httpVersion: "HTTP/1.1", headerFields: Self.headers)!
        client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        send(Self.chunks)
    }

    /// One chunk at a time, so a cancelled download stops the sending.
    private func send(_ left: Int) {
        guard !stopped else { return }
        guard left > 0 else {
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        Self.served += Self.chunk.count
        client?.urlProtocol(self, didLoad: Self.chunk)
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.005) { self.send(left - 1) }
    }
}

final class KeyFetcherTests: XCTestCase {
    private let url = URL(string: "https://example.org/key.asc")!

    override func setUp() {
        FakeServer.status = 200
        FakeServer.headers = [:]
        FakeServer.chunk = Data(repeating: 0x61, count: 100)
        FakeServer.chunks = 1
        FakeServer.served = 0
    }

    private func fetch(limit: Int = 1000) async throws -> Data {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [FakeServer.self]
        return try await KeyFetcher.fetch(url, limit: limit, configuration: configuration)
    }

    private func assertFails(
        _ expected: KeyFetcher.FetchError, limit: Int = 1000, line: UInt = #line
    ) async {
        do {
            _ = try await fetch(limit: limit)
            XCTFail("should have failed", line: line)
        } catch {
            XCTAssertEqual(error as? KeyFetcher.FetchError, expected, "\(error)", line: line)
        }
    }

    func testUpToTheLimitIsAccepted() async throws {
        FakeServer.chunks = 10
        let data = try await fetch()
        XCTAssertEqual(data.count, 1000)
    }

    func testDownloadStopsAtTheLimit() async {
        FakeServer.chunks = 500
        await assertFails(.tooLarge)
        XCTAssertLessThan(FakeServer.served, 50_000, "the rest was still downloaded")
    }

    func testTooLargeContentLengthIsRejectedEarly() async {
        FakeServer.headers = ["Content-Length": "50000"]
        FakeServer.chunks = 500
        await assertFails(.tooLarge)
        XCTAssertLessThan(FakeServer.served, 1000)
    }

    func testStatusCodes() async {
        FakeServer.status = 404
        await assertFails(.notFound)
        FakeServer.status = 500
        await assertFails(.http(500))
    }

    /// The delegate is called directly: Foundation on Linux cannot redirect in a `URLProtocol`.
    func testRedirectAwayFromHTTPSIsRefused() throws {
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        func follows(_ target: String) throws -> Bool {
            let response = try XCTUnwrap(
                HTTPURLResponse(
                    url: url, statusCode: 302, httpVersion: "HTTP/1.1", headerFields: nil))
            var next: URLRequest?
            LimitedDownload(limit: 1000).urlSession(
                session, task: session.dataTask(with: url), willPerformHTTPRedirection: response,
                newRequest: URLRequest(url: try XCTUnwrap(URL(string: target)))
            ) { next = $0 }
            return next != nil
        }
        XCTAssertTrue(try follows("https://www.example.org/key.asc"))
        XCTAssertFalse(try follows("http://example.org/key.asc"))
        XCTAssertFalse(try follows("file:///etc/passwd"))
    }
}
