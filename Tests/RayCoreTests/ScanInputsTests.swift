import XCTest
@testable import RayCore

private final class InputEvents: ScanProgress {
    func status(_ message: String, done: Int, total: Int) {}
    func log(_ message: String) {}
    func summary(_ text: String) {}
    func probed(_ ids: [String]) throws {}
    func verified(_ records: [VerificationRecord]) throws {}
}
private actor InputFetcher: TextFetching {
    let blocklist: String?, slow: Bool
    var calls: [String] = []
    init(blocklist: String?, slow: Bool = false) { self.blocklist = blocklist; self.slow = slow }
    func fetch(_ url: String) async throws -> String {
        calls.append(url)
        if slow { try await Task.sleep(nanoseconds: 3_000_000_000) }
        if url == ScanInputLoader.blocklistURL {
            guard let blocklist else { throw CoreError.message("offline") }
            return blocklist
        }
        return "vless://id@example.com:443?security=tls"
    }
}
final class ScanInputsTests: XCTestCase {
    private var settings: Settings { var s = Settings(); s.sources = ["https://example.com/list"]; return s }
    func testFreshBlocklistIsReusedAndExtraLinksAreIncluded() async throws {
        var s = settings; s.cachedBlocklistAt = Int64(Date().timeIntervalSince1970 * 1000)
        s.extraLinks = "vless://other@other.example:443?security=tls"
        let fetcher = InputFetcher(blocklist: nil)
        let input = try await ScanInputLoader.load(settings: s, cachedBlocklist: "1.2.3.0/24", using: fetcher, deadline: Date().addingTimeInterval(5), progress: InputEvents())
        XCTAssertEqual(input.candidates.count, 2); XCTAssertNotNil(input.blocklist)
        XCTAssertNil(input.refreshedBlocklist)
        let calls = await fetcher.calls; XCTAssertFalse(calls.contains(ScanInputLoader.blocklistURL))
    }
    func testRefreshInvalidFallsBackOnlyToValidCache() async throws {
        let fetcher = InputFetcher(blocklist: "not a range")
        let input = try await ScanInputLoader.load(settings: settings, cachedBlocklist: "1.2.3.0/24", using: fetcher, deadline: Date().addingTimeInterval(5), progress: InputEvents())
        XCTAssertNil(input.refreshedBlocklist); XCTAssertEqual(input.blocklist?.count, 1)
        do {
            _ = try await ScanInputLoader.load(settings: settings, cachedBlocklist: nil, using: fetcher, deadline: Date().addingTimeInterval(5), progress: InputEvents())
            XCTFail("An invalid blocklist must not turn safety off")
        } catch {}
    }
    func testRefreshReturnsValidSeparateBlocklist() async throws {
        let input = try await ScanInputLoader.load(settings: settings, cachedBlocklist: nil, using: InputFetcher(blocklist: "2.3.4.0/24"), deadline: Date().addingTimeInterval(5), progress: InputEvents())
        XCTAssertEqual(input.refreshedBlocklist, "2.3.4.0/24"); XCTAssertNotNil(input.refreshedAt)
        XCTAssertTrue(input.blocklist?.contains(IPAddress("2.3.4.5")!) == true)
    }
    func testSourceDeadlineCancelsFetch() async throws {
        let s = settings, start = ProcessInfo.processInfo.systemUptime
        do {
            _ = try await ScanInputLoader.load(settings: s, cachedBlocklist: nil, using: InputFetcher(blocklist: nil, slow: true), deadline: Date().addingTimeInterval(0.15), progress: InputEvents())
            XCTFail("Expected deadline")
        } catch { XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 1) }
    }
}
