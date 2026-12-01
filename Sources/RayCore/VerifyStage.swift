import Foundation

/// A driver owns exactly one managed Xray instance. start must allocate distinct
/// ports, build matching inbound/outbound routes, and check that inbounds answer.
public protocol BatchProxyDriver {
    func start(_ batch: [PinnedCandidate], deadline: Date) async throws -> [Int]
    func stop() async
    func client(port: Int, deadline: Date) -> TrafficClient
}
public struct VerifyStats {
    public var tested = 0, passed = 0, http = 0, speed = 0, sites = 0, stability = 0
    public var noSpeedSample = 0, speedRetries = 0, speedRescued = 0, sitesRescued = 0, engineErrors = 0
    public init() {}
    public var summary: String { "tested: \(tested), passed: \(passed), HTTP: \(http), speed: \(speed) (no sample: \(noSpeedSample)), sites: \(sites), stability: \(stability), engine errors: \(engineErrors), speed retries: \(speedRetries), speed rescued: \(speedRescued), site retries rescued: \(sitesRescued)" }
    mutating func add(_ result: VerifyOutcome) {
        tested += 1; if result.passed { passed += 1 }
        switch result.rejection { case .http: http += 1; case .speed: speed += 1; case .sites: sites += 1; case .stability: stability += 1; case nil: break }
        if result.noSpeedSample { noSpeedSample += 1 }; speedRetries += result.speedRetries
        if result.speedRescued { speedRescued += 1 }; if result.sitesRescued { sitesRescued += 1 }
    }
}
public struct VerificationRecord { public let config: Config, outcome: VerifyOutcome }
public struct VerifiedBatch { public let records: [VerificationRecord], stats: VerifyStats, stoppedEarly: Bool }
public enum VerifyStage {
    private static func runBatch(_ batch: [(candidate: PinnedCandidate, pingMs: Int)], settings: Settings, driver: BatchProxyDriver, deadline: Date) async throws -> [VerificationRecord] {
        let ports: [Int]
        do { ports = try await driver.start(batch.map(\.candidate), deadline: deadline) }
        catch { await driver.stop(); throw error }
        guard ports.count == batch.count, Set(ports).count == ports.count, ports.allSatisfy({ (1...65535).contains($0) }) else { await driver.stop(); throw CoreError.message("Proxy returned invalid ports") }
        // Android measurements: 10 per shared core saved ~0.7s/start; 2 verification
        // lanes prevent a 10-config batch from opening ~60 simultaneous sockets.
        var records: [Int:VerificationRecord] = [:]
        await withTaskGroup(of: (Int, VerificationRecord?).self) { group in
            var next = 0
            func submit(_ i: Int) {
                let item = batch[i], client = driver.client(port: ports[i], deadline: deadline)
                group.addTask {
                    let result = await Verification.check(client, settings: settings)
                    // A cancelled or expired traffic test is incomplete, not evidence
                    // that this server failed its gates. Never checkpoint it as failed.
                    guard !Task.isCancelled, Date() < deadline else { return (i, nil) }
                    var config = item.candidate.original; config.pingMs = item.pingMs
                    config.speedKbps = result.speedKbps ?? 0; config.sitesOk = result.sites; config.passed = result.passed
                    return (i, VerificationRecord(config: config, outcome: result))
                }
            }
            while next < min(2, batch.count), Date() < deadline, !Task.isCancelled { submit(next); next += 1 }
            while let (index, value) = await group.next() {
                if let value { records[index] = value }
                if next < batch.count, Date() < deadline, !Task.isCancelled { submit(next); next += 1 }
            }
        }
        await driver.stop()
        return records.keys.sorted().compactMap { records[$0] }
    }
    /// Checkpoints only completed verification records, so skipped entries are not
    /// falsely written as failed. Retry a failed batch twice, then singles.
    public static func run(_ alive: [(candidate: PinnedCandidate, pingMs: Int)], settings: Settings, driver: BatchProxyDriver, deadline: Date, checkpoint: ([VerificationRecord]) throws -> Void) async throws -> VerifiedBatch {
        var all: [VerificationRecord] = [], stats = VerifyStats(), index = 0, startedAny = false
        func record(_ records: [VerificationRecord]) throws {
            guard !records.isEmpty else { return }
            for item in records { stats.add(item.outcome) }
            all += records
            try checkpoint(records)
        }
        while index < alive.count && Date() < deadline && !Task.isCancelled && stats.passed < settings.maxResults {
            let end = min(index + 10, alive.count), batch = Array(alive[index..<end]); var records: [VerificationRecord]?, failure: Error?
            for _ in 0..<2 where records == nil && Date() < deadline {
                do { records = try await runBatch(batch, settings: settings, driver: driver, deadline: deadline); startedAny = true }
                catch { stats.engineErrors += 1; failure = error }
            }
            var completed = 0
            if let records { try record(records); completed = records.count }
            else {
                for item in batch where Date() < deadline && !Task.isCancelled {
                    let individual: [VerificationRecord]
                    do { individual = try await runBatch([item], settings: settings, driver: driver, deadline: deadline); startedAny = true }
                    catch { stats.engineErrors += 1; failure = error; continue }
                    // Do not confuse a persistence failure with a core startup failure.
                    try record(individual); completed += individual.count
                }
                if !startedAny && Date() < deadline { throw CoreError.message("Verification engine could not start: \(failure?.localizedDescription ?? "unknown error")") }
            }
            index += completed
            // Engine failures or a deadline must not silently mark untouched entries as tested.
            if completed < batch.count { break }
        }
        return VerifiedBatch(records: all, stats: stats, stoppedEarly: index < alive.count || Date() >= deadline || Task.isCancelled)
    }
}
