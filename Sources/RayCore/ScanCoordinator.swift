import Foundation

/// One manual, foreground scan. No scheduler, background scan, VPN, or implicit
/// retries of quality gates. The owner must prevent concurrent scan sessions.
public final class ScanCoordinator {
    private let engine: ManagedXray, ledger: ScanLedger, store: StateStore
    private let geo = Geo(), geoService: GeoService, fetcher: TextFetching
    public init(engine: ManagedXray, ledger: ScanLedger, store: StateStore,
                geoService: GeoService, fetcher: TextFetching = SourceDownloader()) {
        self.engine = engine; self.ledger = ledger; self.store = store
        self.geoService = geoService; self.fetcher = fetcher
    }
    public func run(control: ProbeControl) async throws -> ScanReport {
        // Android scan clock: 20 minutes; the 2,000-config default is a ceiling.
        let deadline = Date().addingTimeInterval(20 * 60)
        try ledger.beginScan()
        do {
            await engine.stop() // previous managed core, if any; no system VPN involved
            try Task.checkCancellation()
            let initial = ledger.snapshot().state
            let input = try await ScanInputLoader.load(settings: initial.settings, cachedBlocklist: store.loadBlocklist(), using: fetcher, deadline: deadline, progress: ledger)
            if let text = input.refreshedBlocklist, let time = input.refreshedAt { try ledger.refreshedBlocklist(text, at: time) }
            let report = try await ScanPipeline.run(candidates: input.candidates, settings: initial.settings, blocklist: input.blocklist,
                seen: Set(initial.probedIds), failed: initial.failedIds, network: engine, driver: engine,
                control: control, progress: ledger, deadline: deadline)
            await engine.stop()
            try Task.checkCancellation()
            // Existing entries are included for country backfill. Lookup is
            // post-verification and cannot turn a failed candidate into a result.
            ledger.status("Looking up countries", done: 0, total: ledger.snapshot().state.results.count)
            let enriched = await geo.fill(ledger.snapshot().state.results, service: geoService, deadline: Date().addingTimeInterval(6))
            try ledger.countries(enriched)
            ledger.status("Finished: \(report.results.count) newly verified", done: report.verification.tested, total: report.probe.alive.count)
            try ledger.endScan()
            return report
        } catch {
            await engine.stop()
            let message = error is CancellationError ? "Scan cancelled" : error.localizedDescription
            ledger.log(message)
            try? ledger.endScan(error: message)
            throw error
        }
    }
}
