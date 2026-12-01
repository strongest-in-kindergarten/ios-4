import XCTest
@testable import RayCore

final class ScanLedgerTests: XCTestCase {
    func testCheckpointsResultsAndFailuresWithoutRewritingLinks() throws {
        let suite = "test.rayfinder.\(UUID().uuidString)", defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = StateStore(defaults: defaults), ledger = ScanLedger(state: AppState(), store: store)
        let c = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls#old"))
        try ledger.beginScan(); try ledger.probed([c.id]); try ledger.probed([c.id])
        let passed = VerifyOutcome(passed: true, rejection: nil, speedKbps: 300, sites: ["youtube"], speedRetries: 0, speedRescued: false, sitesRescued: false, noSpeedSample: false)
        try ledger.verified([VerificationRecord(config: c, outcome: passed)])
        var saved = store.load().state
        XCTAssertEqual(saved.probedIds, [c.id]); XCTAssertEqual(saved.results.count, 1)
        XCTAssertEqual(saved.results[0].link, c.link); XCTAssertEqual(saved.lastNewLinks, [c.link])
        var withCountry = c; withCountry.country = "DE"
        try ledger.countries([withCountry]); saved = store.load().state
        XCTAssertEqual(saved.results[0].country, "DE"); XCTAssertEqual(saved.results[0].link, c.link)
        let failed = VerifyOutcome(passed: false, rejection: .speed, speedKbps: nil, sites: [], speedRetries: 1, speedRescued: false, sitesRescued: false, noSpeedSample: true)
        try ledger.verified([VerificationRecord(config: c, outcome: failed)])
        saved = store.load().state
        XCTAssertTrue(saved.results.isEmpty); XCTAssertNotNil(saved.failedIds[c.id])
    }
    func testBlocklistLivesOutsideStateBlob() throws {
        let suite = "test.rayfinder.\(UUID().uuidString)", defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = StateStore(defaults: defaults), ledger = ScanLedger(state: AppState(), store: store)
        try ledger.refreshedBlocklist("1.2.3.0/24", at: 1234)
        XCTAssertEqual(store.loadBlocklist(), "1.2.3.0/24")
        XCTAssertEqual(store.load().state.settings.cachedBlocklistAt, 1234)
        let data = try XCTUnwrap(defaults.data(forKey: "rayfinder.state"))
        XCTAssertFalse(String(decoding: data, as: UTF8.self).contains("1.2.3.0/24"))
    }
}
