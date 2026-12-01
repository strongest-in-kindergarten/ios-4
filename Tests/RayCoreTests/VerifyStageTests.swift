import XCTest
@testable import RayCore
private actor DriverState {
    var starts: [[String]] = [], stops = 0, active = 0, peak = 0
    func started(_ batch: [PinnedCandidate]) { starts.append(batch.map { $0.original.id }) }
    func stopped() { stops += 1 }
    func enter() { active += 1; peak = max(peak, active) }
    func leave() { active -= 1 }
}
private struct PassingTraffic: TrafficClient {
    let state: DriverState
    func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse? {
        if url == Verification.primary || url == Verification.alternate { return TrafficResponse(status: 204, body: Data(), bodySeconds: 1) }
        if url == Verification.speedURL { return TrafficResponse(status: 200, body: Data(repeating: 1, count: 100000), bodySeconds: 1) }
        return TrafficResponse(status: 200, body: Data("youtube instagram twitch ai studio github".utf8), bodySeconds: 1)
    }
}
private struct MockDriver: BatchProxyDriver {
    let state: DriverState
    func start(_ batch: [PinnedCandidate], deadline: Date) async throws -> [Int] { await state.started(batch); return Array(12000..<(12000 + batch.count)) }
    func stop() async { await state.stopped() }
    func client(port: Int, deadline: Date) -> TrafficClient { PassingTraffic(state: state) }
}
final class VerifyStageTests: XCTestCase {
    func testBatchesAndIncrementalCheckpoints() async throws {
        let list: [(candidate: PinnedCandidate, pingMs: Int)] = try (0..<13).map { i in
            let config = try XCTUnwrap(Parser.parse("vless://\(i)@h\(i).example:443?security=tls"))
            return (try EndpointSafety.pin(config, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24")), 42)
        }
        let state = DriverState(); var completed = 0
        let result = try await VerifyStage.run(list, settings: Settings(), driver: MockDriver(state: state), deadline: Date().addingTimeInterval(20), checkpoint: { completed += $0.count })
        XCTAssertEqual(result.stats.passed, 13); XCTAssertEqual(result.stats.tested, 13); XCTAssertEqual(completed, 13)
        let sizes = await state.starts.map(\.count); XCTAssertEqual(sizes, [10,3]); let stops = await state.stops; XCTAssertEqual(stops, 2)
        XCTAssertTrue(result.records.allSatisfy { $0.config.pingMs == 42 && $0.outcome.passed })
    }
}
extension VerifyStageTests {
    func testCheckpointFailureStopsAfterOneStartedBatch() async throws {
        let list: [(candidate: PinnedCandidate, pingMs: Int)] = try (0..<12).map { i in
            let c = try XCTUnwrap(Parser.parse("vless://\(i)@h\(i).example:443?security=tls"))
            return (try EndpointSafety.pin(c, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24")), 42)
        }
        struct SaveFailed: Error {}
        let state = DriverState()
        do { _ = try await VerifyStage.run(list, settings: Settings(), driver: MockDriver(state: state), deadline: Date().addingTimeInterval(20), checkpoint: { _ in throw SaveFailed() }); XCTFail("Expected save failure") }
        catch { let starts = await state.starts.count; XCTAssertEqual(starts, 1); let stops = await state.stops; XCTAssertEqual(stops, 1) }
    }
}
private struct BlockingTraffic: TrafficClient {
    func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse? {
        try? await Task.sleep(nanoseconds: 200_000_000)
        return nil
    }
}
private struct BlockingDriver: BatchProxyDriver {
    let state: DriverState
    func start(_ batch: [PinnedCandidate], deadline: Date) async throws -> [Int] { await state.started(batch); return Array(12000..<(12000 + batch.count)) }
    func stop() async { await state.stopped() }
    func client(port: Int, deadline: Date) -> TrafficClient { BlockingTraffic() }
}
extension VerifyStageTests {
    func testExpiredVerificationIsNotMarkedFailed() async throws {
        let c = try XCTUnwrap(Parser.parse("vless://x@example.com:443?security=tls"))
        let pinned = try EndpointSafety.pin(c, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24"))
        let state = DriverState(); var persisted = 0
        let result = try await VerifyStage.run([(pinned, 42)], settings: Settings(), driver: BlockingDriver(state: state), deadline: Date().addingTimeInterval(0.05), checkpoint: { persisted += $0.count })
        XCTAssertEqual(result.stats.tested, 0); XCTAssertEqual(persisted, 0); XCTAssertTrue(result.stoppedEarly)
        let stops = await state.stops; XCTAssertEqual(stops, 1)
    }
}
private struct FallbackDriver: BatchProxyDriver {
    let state: DriverState
    let failFirstSingle: Bool
    func start(_ batch: [PinnedCandidate], deadline: Date) async throws -> [Int] {
        await state.started(batch)
        if batch.count > 1 || (failFirstSingle && batch.first?.original.link.contains("vless://0@") == true) {
            throw CoreError.message("fixture startup error")
        }
        return [12555]
    }
    func stop() async { await state.stopped() }
    func client(port: Int, deadline: Date) -> TrafficClient { PassingTraffic(state: state) }
}
extension VerifyStageTests {
    func testBatchFailureFallsBackAndOnlyCompletedItemsAreCheckpointed() async throws {
        let list: [(candidate: PinnedCandidate, pingMs: Int)] = try (0..<3).map { i in
            let c = try XCTUnwrap(Parser.parse("vless://\(i)@h\(i).example:443?security=tls"))
            return (try EndpointSafety.pin(c, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24")), 42)
        }
        let state = DriverState(); var saved: [String] = []
        let result = try await VerifyStage.run(list, settings: Settings(), driver: FallbackDriver(state: state, failFirstSingle: true), deadline: Date().addingTimeInterval(20), checkpoint: { saved += $0.map { $0.config.id } })
        XCTAssertEqual(result.stats.engineErrors, 3); XCTAssertEqual(result.stats.tested, 2); XCTAssertEqual(result.stats.passed, 2)
        XCTAssertEqual(saved, [list[1].candidate.original.id, list[2].candidate.original.id])
        XCTAssertFalse(saved.contains(list[0].candidate.original.id)); XCTAssertTrue(result.stoppedEarly)
        let sizes = await state.starts.map(\.count); XCTAssertEqual(sizes, [3,3,1,1,1])
        let stops = await state.stops; XCTAssertEqual(stops, 5)
    }
    func testFullCancellationNeverMarksUnfinishedAsFailed() async throws {
        let c = try XCTUnwrap(Parser.parse("vless://x@example.com:443?security=tls"))
        let pinned = try EndpointSafety.pin(c, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24"))
        let state = DriverState()
        let task = Task { try await VerifyStage.run([(pinned, 42)], settings: Settings(), driver: BlockingDriver(state: state), deadline: Date().addingTimeInterval(5), checkpoint: { _ in XCTFail("Interrupted work must not be saved as failed") }) }
        try await Task.sleep(nanoseconds: 25_000_000); task.cancel()
        let result = try await task.value
        XCTAssertTrue(result.stoppedEarly); XCTAssertEqual(result.stats.tested, 0)
        let stops = await state.stops; XCTAssertEqual(stops, 1)
    }
}
