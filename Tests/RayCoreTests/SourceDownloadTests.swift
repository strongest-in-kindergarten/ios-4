import XCTest
@testable import RayCore
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
private actor Fetcher: TextFetching {
    private var active = 0, maxActive = 0
    func fetch(_ url: String) async throws -> String {
        active += 1; maxActive = max(maxActive, active)
        try? await Task.sleep(nanoseconds: 20_000_000); active -= 1
        if url.contains("raw.githubusercontent") { throw DownloadError.http(500) }
        return "vless://id@example.com:443?security=tls"
    }
    func peak() -> Int { maxActive }
}
private final class TestURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(repeating: 65, count: 200))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
final class SourceDownloadTests: XCTestCase {
    func testMirrorFallbackAndWorkers() async {
        let fetcher = Fetcher(), sources = (0..<9).map { "https://raw.githubusercontent.com/user/repo/main/\($0).txt" }
        let result = await SourceFetcher.fetchAll(sources, using: fetcher)
        XCTAssertEqual(result.map(\.source), sources); XCTAssertTrue(result.allSatisfy { $0.usedURL?.contains("jsdelivr.net") == true })
        let peak = await fetcher.peak(); XCTAssertLessThanOrEqual(peak, 4); XCTAssertGreaterThan(peak, 1)
    }
    func testStreamingLimit() async throws {
        let config = URLSessionConfiguration.ephemeral; config.protocolClasses = [TestURLProtocol.self]
        do { _ = try await SourceDownloader(configuration: config, limit: 100).fetch("https://example.com/a"); XCTFail("should reject oversized stream") }
        catch { XCTAssertTrue(error is DownloadError) }
    }
}
