import Foundation

/// All implementations must honour the supplied deadline and cancellation. DNS
/// must return every answer, not just the first, so mixed private/public answers
/// cannot bypass endpoint safety. Inputs sent to TCP and ping are already pinned.
public protocol ScanNetwork {
    func resolve(_ host: String, deadline: Date) async -> [String]
    func tcp(_ candidate: PinnedCandidate, deadline: Date) async -> Bool
    func ping(_ candidates: [PinnedCandidate], deadline: Date) async throws -> [ProbeObservation]
}

/// Callbacks may arrive on different executor threads; implementations must
/// serialize persistence. A throwing checkpoint stops the scan rather than
/// claiming progress that wasn't saved. Records contain only completed tests.
public protocol ScanProgress: AnyObject {
    func status(_ message: String, done: Int, total: Int)
    func log(_ message: String)
    func summary(_ text: String)
    func probed(_ ids: [String]) throws
    func verified(_ records: [VerificationRecord]) throws
}

public struct ScanReport {
    public let results: [Config], preparation: PreparationCounts, dnsApproved: Int, tcpApproved: Int
    public let usedTCPFallback: Bool, probe: ProbeResult, verification: VerifyStats
    public let stoppedEarly: Bool
}

public enum ScanPipeline {
    /// Scanner stages after fetching sources and the separately stored blocklist.
    /// No result is emitted until the complete verification gate passes. A TCP
    /// fallback can only reuse already-vetted, pinned endpoints; unlike the Java
    /// DNS fallback it never reintroduces a private/unsafe or unresolved host.
    public static func run(candidates: [Candidate], settings: Settings, blocklist: Blocklist?,
                           seen: Set<String>, failed: [String:Int64], network: ScanNetwork,
                           driver: BatchProxyDriver, control: ProbeControl, progress: ScanProgress,
                           deadline: Date) async throws -> ScanReport {
        func check() throws {
            try Task.checkCancellation()
            guard Date() < deadline else { throw CoreError.message("Scan deadline reached") }
        }
        try check()
        progress.status("Parsing and safety checks", done: 0, total: candidates.count)
        let prepared = try Ordering.prepare(candidates, settings: settings, blocklist: blocklist,
                                            seen: seen, failed: failed, now: Int64(Date().timeIntervalSince1970 * 1000))
        progress.log("Links: \(prepared.counts.links), parsed: \(prepared.counts.parsed), safe: \(prepared.counts.safe), unique: \(prepared.counts.unique), shortlisted: \(prepared.counts.shortlisted)")
        try check()
        guard !prepared.configs.isEmpty else { throw CoreError.message("No configs survived parsing and safety checks") }

        progress.status("Checking DNS safety", done: 0, total: prepared.configs.count)
        // The reference uses 12 DNS workers. Results retain shortlist ordering.
        let vetted: [PinnedCandidate] = await withTaskGroup(of: (Int, PinnedCandidate?).self) { group in
            var next = 0, completed = 0, results: [Int:PinnedCandidate] = [:]
            func submit(_ i: Int) {
                let config = prepared.configs[i]
                group.addTask {
                    let addresses = IPAddress(config.host) == nil ? await network.resolve(config.host, deadline: deadline) : [config.host]
                    guard !Task.isCancelled, Date() < deadline else { return (i, nil) }
                    return (i, try? EndpointSafety.pin(config, addresses: addresses, settings: settings, blocklist: blocklist))
                }
            }
            while next < min(12, prepared.configs.count), Date() < deadline, !Task.isCancelled { submit(next); next += 1 }
            while let (index, item) = await group.next() {
                completed += 1
                if let item { results[index] = item }
                progress.status("Checking DNS safety", done: completed, total: prepared.configs.count)
                if next < prepared.configs.count, Date() < deadline, !Task.isCancelled { submit(next); next += 1 }
            }
            return results.keys.sorted().compactMap { results[$0] }
        }
        try check()
        progress.log("DNS safety: \(prepared.configs.count - vetted.count) rejected, \(vetted.count) approved")
        guard !vetted.isEmpty else { throw CoreError.message("No candidates passed DNS safety; unsafe addresses were not reused") }

        progress.status("Checking TCP reachability", done: 0, total: vetted.count)
        // Reference uses 50 workers and a 2-second connect timeout. TCP is only
        // a prefilter, and all-dead falls back to the DNS-vetted list.
        let tcpAlive: [PinnedCandidate] = await withTaskGroup(of: (Int, Bool).self) { group in
            var next = 0, completed = 0, indices: Set<Int> = []
            func submit(_ i: Int) {
                let candidate = vetted[i], end = min(deadline, Date().addingTimeInterval(2))
                group.addTask { (i, await network.tcp(candidate, deadline: end)) }
            }
            while next < min(50, vetted.count), Date() < deadline, !Task.isCancelled { submit(next); next += 1 }
            while let (index, ok) = await group.next() {
                completed += 1; if ok { indices.insert(index) }
                progress.status("Checking TCP reachability", done: completed, total: vetted.count)
                if next < vetted.count, Date() < deadline, !Task.isCancelled { submit(next); next += 1 }
            }
            return indices.sorted().map { vetted[$0] }
        }
        try check()
        let fallback = tcpAlive.isEmpty, toProbe = fallback ? vetted : tcpAlive
        progress.log(fallback ? "TCP precheck found none; probing DNS-vetted endpoints" : "TCP precheck: \(tcpAlive.count) reachable")
        progress.status("Fast proxy probe", done: 0, total: toProbe.count)
        let probe = try await ProbeStage.run(toProbe, control: control, deadline: deadline, checkpoint: { ids in
            try progress.probed(ids)
            progress.status("Fast proxy probe", done: ids.count, total: toProbe.count)
        }, ping: { batch in try await network.ping(batch, deadline: deadline) })
        for _ in probe.errors { progress.log("A proxy probe batch failed") }
        try check()
        progress.log("Probed: \(probe.probedIDs.count); alive: \(probe.alive.count); probe errors: \(probe.errors.count)")
        progress.status("Verifying real traffic", done: 0, total: probe.alive.count)
        let verified = try await VerifyStage.run(probe.alive, settings: settings, driver: driver, deadline: deadline, checkpoint: { records in
            try progress.verified(records)
        })
        let passed = verified.records.filter { $0.outcome.passed }.map(\.config)
        let results = Array(passed.prefix(settings.maxResults))
        let text = "links=\(prepared.counts.links), parsed=\(prepared.counts.parsed), safe=\(prepared.counts.safe), unique=\(prepared.counts.unique), shortlisted=\(prepared.counts.shortlisted), dns=\(vetted.count), tcp=\(tcpAlive.count)\(fallback ? " (fallback)" : ""), probed=\(probe.probedIDs.count), alive=\(probe.alive.count), \(verified.stats.summary), results=\(results.count)"
        progress.summary(text)
        progress.status("Finished", done: verified.stats.tested, total: probe.alive.count)
        return ScanReport(results: results, preparation: prepared.counts, dnsApproved: vetted.count,
                          tcpApproved: tcpAlive.count, usedTCPFallback: fallback, probe: probe,
                          verification: verified.stats, stoppedEarly: probe.stoppedEarly || verified.stoppedEarly)
    }
}
