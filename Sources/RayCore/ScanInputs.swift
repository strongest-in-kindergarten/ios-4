import Foundation

public struct ScanInputs {
    public let candidates: [Candidate], blocklist: Blocklist?, refreshedBlocklist: String?
    public let refreshedAt: Int64?, sourceFailures: Int
}
public enum ScanInputLoader {
    public static let blocklistURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
    public static func load(settings: Settings, cachedBlocklist: String?, using fetcher: TextFetching = SourceDownloader(),
                            deadline: Date, progress: ScanProgress) async throws -> ScanInputs {
        progress.status("Fetching sources", done: 0, total: settings.sources.count)
        let fetched = try await Deadline.run(deadline: deadline) {
            await SourceFetcher.fetchAll(settings.sources, using: fetcher)
        }
        try Task.checkCancellation()
        var candidates = fetched.flatMap { item in item.links.map { Candidate(link: $0, source: item.source) } }
        candidates += SourceText.extract(settings.extraLinks).map { Candidate(link: $0, source: "your links") }
        let failures = fetched.filter { $0.usedURL == nil }.count
        progress.log("Source lists: \(fetched.count), failed: \(failures); extracted links: \(candidates.count)")
        guard !candidates.isEmpty else { throw CoreError.message("No source links were found") }
        guard settings.useBlocklist else { return ScanInputs(candidates: candidates, blocklist: nil, refreshedBlocklist: nil, refreshedAt: nil, sourceFailures: failures) }

        let now = Int64(Date().timeIntervalSince1970 * 1000)
        var text = cachedBlocklist ?? "", updated: String?, updatedAt: Int64?
        let cachedValid = Blocklist(text).count > 0
        // Reference blocklist cache is 24 hours; a failed refresh uses the last
        // valid cached list, never an empty/unvalidated replacement.
        let fresh = cachedValid && settings.cachedBlocklistAt > 0 && now >= settings.cachedBlocklistAt && now - settings.cachedBlocklistAt < 24 * 60 * 60 * 1000
        if !fresh {
            do {
                let candidate = try await Deadline.run(deadline: min(deadline, Date().addingTimeInterval(15))) { try await fetcher.fetch(blocklistURL) }
                guard Blocklist(candidate).count > 0 else { throw CoreError.message("Blocklist contained no valid ranges") }
                text = candidate; updated = candidate; updatedAt = Int64(Date().timeIntervalSince1970 * 1000)
                progress.log("Blocklist refreshed")
            } catch is CancellationError { throw CancellationError() }
            catch { progress.log("Blocklist refresh failed; checking cached copy") }
        }
        try Task.checkCancellation()
        guard Date() < deadline else { throw CoreError.message("Scan deadline reached") }
        let blocklist = Blocklist(text)
        guard blocklist.count > 0 else { throw CoreError.message("Enabled blocklist is unavailable or invalid") }
        progress.log("Blocklist: \(blocklist.count) merged IPv4 ranges")
        return ScanInputs(candidates: candidates, blocklist: blocklist, refreshedBlocklist: updated,
                          refreshedAt: updatedAt, sourceFailures: failures)
    }
}
