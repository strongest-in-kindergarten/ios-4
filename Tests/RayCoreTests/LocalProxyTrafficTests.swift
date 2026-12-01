import XCTest
@testable import RayCore
final class LocalProxyTrafficTests: XCTestCase {
    func testRejectsInvalidRequestsBeforeAnyNetwork() async {
        let client = LocalProxyTraffic(port: 0, deadline: Date().addingTimeInterval(5))
        let badPort = await client.fetch("http://example.com", limit: 10, timeout: 1); XCTAssertNil(badPort)
        let validPort = LocalProxyTraffic(port: 43210, deadline: Date().addingTimeInterval(5))
        for url in ["file:///etc/passwd", "http://127.0.0.1/", "http://localhost/", "http://user:pass@example.com/"] {
            let result = await validPort.fetch(url, limit: 10, timeout: 1); XCTAssertNil(result, url)
        }
        let tooMuch = await validPort.fetch("https://example.com", limit: 100001, timeout: 1); XCTAssertNil(tooMuch)
        let expired = LocalProxyTraffic(port: 12345, deadline: Date().addingTimeInterval(-1))
        let result = await expired.fetch("http://example.com", limit: 1, timeout: 1); XCTAssertNil(result)
    }
}
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
private final class FixtureProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let url = request.url!, path = url.path
        let headers = path == "/bad204" ? ["Content-Length":"1"] : [:]
        let status = path == "/bad204" || path == "/good204" ? 204 : 200
        let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if path == "/body" { client?.urlProtocol(self, didLoad: Data("abcdefghijklmnop".utf8)) }
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}
extension LocalProxyTrafficTests {
    func testBoundedBodyAndExplicitBad204() async throws {
        let client = LocalProxyTraffic(port: 12345, deadline: Date().addingTimeInterval(5), testProtocols: [FixtureProtocol.self])
        let body = await client.fetch("http://example.com/body", limit: 5, timeout: 2)
        XCTAssertEqual(body?.status, 200); XCTAssertEqual(body?.body, Data("abcde".utf8))
        let good = await client.fetch("http://example.com/good204", limit: 1, timeout: 2)
        XCTAssertEqual(good?.status, 204); XCTAssertTrue(good?.body.isEmpty == true)
        let bad = await client.fetch("http://example.com/bad204", limit: 1, timeout: 2)
        XCTAssertNil(bad)
    }
}
extension LocalProxyTrafficTests {
    func testHTTPS204FailsClosedUntilRawTLSIsImplemented() async {
        let client = LocalProxyTraffic(port: 12345, deadline: Date().addingTimeInterval(5))
        let result = await client.fetch("https://www.gstatic.com/generate_204", limit: 1, timeout: 2)
        XCTAssertNil(result)
    }
}
extension LocalProxyTrafficTests {
    func testRaw204DeadlineIncludesWorkerQueueDelay() async throws {
        let queue = DispatchQueue(label: "test.raw204.blocked")
        let release = DispatchSemaphore(value: 0), started = DispatchSemaphore(value: 0)
        queue.async { started.signal(); release.wait() }
        XCTAssertEqual(started.wait(timeout: .now() + 2), .success)
        defer { release.signal() }
        let start = ProcessInfo.processInfo.systemUptime
        let response = await RawHTTP204.fetch(URL(string: "http://example.com/proof")!, port: 32123, timeout: 0.15, workQueue: queue)
        let elapsed = ProcessInfo.processInfo.systemUptime - start
        XCTAssertNil(response)
        XCTAssertGreaterThanOrEqual(elapsed, 0.1)
        XCTAssertLessThan(elapsed, 1, "A queued worker must not postpone completion until it starts")
    }
    func testRaw204CancellationCompletesWhileWorkerIsQueued() async throws {
        let queue = DispatchQueue(label: "test.raw204.cancelled")
        let release = DispatchSemaphore(value: 0), started = DispatchSemaphore(value: 0)
        queue.async { started.signal(); release.wait() }
        XCTAssertEqual(started.wait(timeout: .now() + 2), .success)
        defer { release.signal() }
        let task = Task { await RawHTTP204.fetch(URL(string: "http://example.com/proof")!, port: 32123, timeout: 5, workQueue: queue) }
        try await Task.sleep(nanoseconds: 50_000_000)
        let start = ProcessInfo.processInfo.systemUptime
        task.cancel()
        let response = await task.value
        XCTAssertNil(response)
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 1)
    }
}
#if canImport(FoundationNetworking)
extension LocalProxyTrafficTests {
    func testLinuxHTTPSFailsClosedRatherThanBypassingProxy() async {
        let client = LocalProxyTraffic(port: 32123, deadline: Date().addingTimeInterval(5))
        let response = await client.fetch("https://example.com/", limit: 100, timeout: 2)
        XCTAssertNil(response, "An unverified Linux URLSession proxy must not silently reach the internet directly")
    }
}
#endif
