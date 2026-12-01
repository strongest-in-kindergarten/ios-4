import XCTest
@testable import RayCore
private actor FixtureTraffic: TrafficClient {
    var counts: [String:Int] = [:], bad204 = false, speedSequence: [TrafficResponse?], siteSecondPass = false
    init(speed: [TrafficResponse?], bad204: Bool = false, siteSecondPass: Bool = false) { speedSequence = speed; self.bad204 = bad204; self.siteSecondPass = siteSecondPass }
    func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse? {
        counts[url, default: 0] += 1
        if url == Verification.primary || url == Verification.alternate || url == Verification.httpsRecheck {
            return TrafficResponse(status: 204, body: bad204 ? Data("x".utf8) : Data(), bodySeconds: 1)
        }
        if url == Verification.speedURL { return speedSequence.isEmpty ? nil : speedSequence.removeFirst() }
        if siteSecondPass && counts[url] == 1 { return TrafficResponse(status: 403, body: Data(), bodySeconds: 1) }
        return TrafficResponse(status: 200, body: Data("youtube instagram twitch ai studio github".utf8), bodySeconds: 1)
    }
    func count(_ url: String) -> Int { counts[url, default: 0] }
}
final class VerificationTests: XCTestCase {
    func test204WithBodyNeverPasses() async {
        let fixture = FixtureTraffic(speed: [], bad204: true)
        let outcome = await Verification.check(fixture, settings: Settings())
        XCTAssertFalse(outcome.passed); XCTAssertEqual(outcome.rejection, .http)
        let calls = await fixture.count(Verification.speedURL); XCTAssertEqual(calls, 0)
    }
    func testSpeedRemeasurementAndSiteRetry() async {
        let slow = TrafficResponse(status: 200, body: Data(repeating: 1, count: 100000), bodySeconds: 10)
        let fast = TrafficResponse(status: 200, body: Data(repeating: 1, count: 100000), bodySeconds: 1)
        let fixture = FixtureTraffic(speed: [slow, fast], siteSecondPass: true)
        let outcome = await Verification.check(fixture, settings: Settings())
        XCTAssertTrue(outcome.passed); XCTAssertTrue(outcome.speedRescued); XCTAssertTrue(outcome.sitesRescued)
        XCTAssertEqual(outcome.speedKbps, 800); XCTAssertEqual(outcome.sites.count, 5)
        let httpsChecks = await fixture.count(Verification.httpsRecheck); XCTAssertEqual(httpsChecks, 0)
    }
    func testSubsampleDoesNotCountAsSpeed() async {
        let partial = TrafficResponse(status: 200, body: Data(repeating: 1, count: 1000), bodySeconds: 0.001)
        let fixture = FixtureTraffic(speed: [partial, partial, partial, partial])
        let outcome = await Verification.check(fixture, settings: Settings())
        XCTAssertFalse(outcome.passed); XCTAssertEqual(outcome.rejection, .speed); XCTAssertTrue(outcome.noSpeedSample)
        XCTAssertEqual(outcome.speedRetries, 2)
    }
}
private actor GateTraffic: TrafficClient {
    var primaryOK = false, alternateOK = true, stabilityOK = false, siteOK = true
    var speedDuration = 1.0
    func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse? {
        if url == Verification.primary { return TrafficResponse(status: primaryOK ? 204 : 503, body: Data(), bodySeconds: 1) }
        if url == Verification.alternate { return TrafficResponse(status: alternateOK ? 204 : 503, body: Data(), bodySeconds: 1) }
        if url == Verification.httpsRecheck { return TrafficResponse(status: stabilityOK ? 204 : 503, body: Data(), bodySeconds: 1) }
        if url == Verification.speedURL { return TrafficResponse(status: 200, body: Data(repeating: 1, count: 100000), bodySeconds: speedDuration) }
        return TrafficResponse(status: siteOK ? 200 : 403, body: Data("youtube instagram twitch ai studio github".utf8), bodySeconds: 1)
    }
    func setSiteOK(_ value: Bool) { siteOK = value }
    func setSpeedDuration(_ value: Double) { speedDuration = value }
}
extension VerificationTests {
    func testAlternate204AndOptionalStabilityGate() async {
        let fixture = GateTraffic(); var settings = Settings()
        let success = await Verification.check(fixture, settings: settings); XCTAssertTrue(success.passed)
        settings.requireStability = true
        let fail = await Verification.check(fixture, settings: settings); XCTAssertFalse(fail.passed); XCTAssertEqual(fail.rejection, .stability)
    }
    func testSiteGateCannotBeSkipped() async {
        let fixture = GateTraffic(); await fixture.setSiteOK(false)
        let result = await Verification.check(fixture, settings: Settings())
        XCTAssertFalse(result.passed); XCTAssertEqual(result.rejection, .sites); XCTAssertTrue(result.sites.isEmpty)
    }
    func testNonFiniteTimingIsNotAcceptedAsSpeed() async {
        let fixture = GateTraffic(); await fixture.setSpeedDuration(Double.leastNonzeroMagnitude)
        let result = await Verification.check(fixture, settings: Settings())
        XCTAssertFalse(result.passed); XCTAssertEqual(result.rejection, .speed); XCTAssertTrue(result.noSpeedSample)
    }
}
