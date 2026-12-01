import XCTest
@testable import RayCore
final class ProbeStageTests: XCTestCase {
    func candidates(_ count: Int) throws -> [PinnedCandidate] {
        try (0..<count).map { i in
            let config = try XCTUnwrap(Parser.parse("vless://u\(i)@h\(i).example:443?security=tls"))
            return try EndpointSafety.pin(config, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24"))
        }
    }
    func testStopPreservesAliveAndDoesNotMarkUnprobed() async throws {
        let all = try candidates(12), control = ProbeControl(); var persisted: [String] = []
        let result = try await ProbeStage.run(all, control: control, deadline: Date().addingTimeInterval(30), lanes: 1, checkpoint: { persisted = $0 }, ping: { batch in
            control.requestStop(); return batch.enumerated().map { ProbeObservation(success: $0.offset == 0, delayMs: 10) }
        })
        XCTAssertTrue(result.stoppedEarly); XCTAssertEqual(persisted.count, 5); XCTAssertEqual(result.alive.count, 1)
        XCTAssertFalse(persisted.contains(all[5].original.id)); XCTAssertEqual(result.alive[0].candidate.original.id, all[0].original.id)
    }
    func testContinuesBeyondFirstBatch() async throws {
        let all = try candidates(12), control = ProbeControl()
        let result = try await ProbeStage.run(all, control: control, deadline: Date().addingTimeInterval(30), lanes: 1, checkpoint: { _ in }, ping: { $0.map { _ in ProbeObservation(success: true, delayMs: 10) } })
        XCTAssertEqual(result.probedIDs.count, 12); XCTAssertEqual(result.alive.count, 12); XCTAssertFalse(result.stoppedEarly)
    }
    func testPersistenceFailurePreventsProbing() async throws {
        let all = try candidates(2), control = ProbeControl(); var called = false
        struct Failure: Error {}
        do { _ = try await ProbeStage.run(all, control: control, deadline: Date().addingTimeInterval(30), lanes: 1, checkpoint: { _ in throw Failure() }, ping: { _ in called = true; return [] }); XCTFail() }
        catch { XCTAssertFalse(called) }
    }
}
