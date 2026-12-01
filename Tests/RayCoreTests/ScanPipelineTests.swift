import XCTest
@testable import RayCore

private final class ScanEvents: ScanProgress, @unchecked Sendable {
    let lock = NSLock()
    var saved: [String] = [], records: [VerificationRecord] = [], finalSummary = ""
    func status(_ message: String, done: Int, total: Int) {}
    func log(_ message: String) {}
    func summary(_ text: String) { lock.lock(); finalSummary = text; lock.unlock() }
    func probed(_ ids: [String]) throws { lock.lock(); saved = ids; lock.unlock() }
    func verified(_ entries: [VerificationRecord]) throws { lock.lock(); records += entries; lock.unlock() }
}
private actor MockNetwork: ScanNetwork {
    var reachedTCP: [String] = [], reachedPing: [String] = []
    let stop: ProbeControl?, tcpWorks: Bool
    init(stop: ProbeControl? = nil, tcpWorks: Bool = true) { self.stop = stop; self.tcpWorks = tcpWorks }
    func resolve(_ host: String, deadline: Date) async -> [String] {
        host == "bad.example" ? ["8.8.8.8", "127.0.0.1"] : ["8.8.8.8"]
    }
    func tcp(_ candidate: PinnedCandidate, deadline: Date) async -> Bool {
        reachedTCP.append(candidate.original.host); return tcpWorks
    }
    func ping(_ candidates: [PinnedCandidate], deadline: Date) async throws -> [ProbeObservation] {
        reachedPing += candidates.map { $0.original.host }
        stop?.requestStop()
        return candidates.map { _ in ProbeObservation(success: true, delayMs: 42) }
    }
}
private struct PipelineTraffic: TrafficClient {
    let passes: Bool
    func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse? {
        if url == Verification.primary || url == Verification.alternate { return TrafficResponse(status: 204, body: Data(), bodySeconds: 1) }
        if url == Verification.speedURL { return passes ? TrafficResponse(status: 200, body: Data(repeating: 1, count: 100000), bodySeconds: 1) : nil }
        return TrafficResponse(status: 200, body: Data("youtube instagram twitch ai studio github".utf8), bodySeconds: 1)
    }
}
private struct PipelineDriver: BatchProxyDriver {
    let passes: Bool
    func start(_ batch: [PinnedCandidate], deadline: Date) async throws -> [Int] { Array(12000..<(12000 + batch.count)) }
    func stop() async {}
    func client(port: Int, deadline: Date) -> TrafficClient { PipelineTraffic(passes: passes) }
}
final class ScanPipelineTests: XCTestCase {
    private func candidates(_ hosts: [String]) -> [Candidate] {
        hosts.enumerated().map { i, host in Candidate(link: "vless://id\(i)@\(host):443?security=tls", source: "test") }
    }
    private var settings: Settings { var s = Settings(); s.useBlocklist = false; return s }
    func testStagesPreserveDNSRejectionDuringTCPFallback() async throws {
        let network = MockNetwork(tcpWorks: false), events = ScanEvents()
        let report = try await ScanPipeline.run(candidates: candidates(["one.example", "bad.example", "two.example"]), settings: settings, blocklist: nil, seen: [], failed: [:], network: network, driver: PipelineDriver(passes: true), control: ProbeControl(), progress: events, deadline: Date().addingTimeInterval(10))
        XCTAssertEqual(report.preparation.shortlisted, 3); XCTAssertEqual(report.dnsApproved, 2)
        XCTAssertTrue(report.usedTCPFallback); XCTAssertEqual(report.results.count, 2)
        let tcpHosts = await network.reachedTCP, pingHosts = await network.reachedPing
        XCTAssertFalse(tcpHosts.contains("bad.example")); XCTAssertFalse(pingHosts.contains("bad.example"))
        XCTAssertEqual(Set(events.saved), Set(report.results.map(\.id)))
        XCTAssertEqual(events.records.count, 2); XCTAssertTrue(events.records.allSatisfy { $0.outcome.passed })
        XCTAssertTrue(events.finalSummary.contains("passed: 2"))
    }
    func testFailedTrafficIsCheckpointedButNeverPresented() async throws {
        let events = ScanEvents()
        let report = try await ScanPipeline.run(candidates: candidates(["one.example"]), settings: settings, blocklist: nil, seen: [], failed: [:], network: MockNetwork(), driver: PipelineDriver(passes: false), control: ProbeControl(), progress: events, deadline: Date().addingTimeInterval(10))
        XCTAssertTrue(report.results.isEmpty); XCTAssertEqual(events.records.count, 1)
        XCTAssertEqual(events.records[0].outcome.rejection, .speed); XCTAssertEqual(report.verification.speed, 1)
    }
    func testStopProbeStillVerifiesClaimedAlive() async throws {
        let control = ProbeControl(), events = ScanEvents()
        let report = try await ScanPipeline.run(candidates: candidates(["a.example", "b.example", "c.example"]), settings: settings, blocklist: nil, seen: [], failed: [:], network: MockNetwork(stop: control), driver: PipelineDriver(passes: true), control: control, progress: events, deadline: Date().addingTimeInterval(10))
        XCTAssertTrue(report.stoppedEarly); XCTAssertEqual(report.results.count, 3)
        XCTAssertEqual(events.saved.count, 3); XCTAssertEqual(events.records.count, 3)
    }
    func testMissingEnabledBlocklistFailsClosed() async throws {
        let events = ScanEvents()
        do {
            _ = try await ScanPipeline.run(candidates: candidates(["one.example"]), settings: Settings(), blocklist: nil, seen: [], failed: [:], network: MockNetwork(), driver: PipelineDriver(passes: true), control: ProbeControl(), progress: events, deadline: Date().addingTimeInterval(10))
            XCTFail("Enabled blocklist must not silently disappear")
        } catch { XCTAssertTrue(events.saved.isEmpty); XCTAssertTrue(events.records.isEmpty) }
    }
}
