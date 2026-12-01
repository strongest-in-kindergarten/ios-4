import Foundation

/// Public ipinfo country lookup, after verification only. The endpoint receives
/// the literal IP, never the subscription link, credentials, or hostname.
public struct SystemGeoService: GeoService {
    private let resolver: SystemResolver, fetcher: TextFetching
    public init(resolver: SystemResolver = SystemResolver(), fetcher: TextFetching = SourceDownloader(limit: 16)) {
        self.resolver = resolver; self.fetcher = fetcher
    }
    public func resolve(_ hostname: String, deadline: Date) async -> [String] {
        await resolver.resolve(hostname, deadline: deadline)
    }
    public func country(_ address: String, deadline: Date) async -> String? {
        guard IPAddress(address) != nil, Date() < deadline, !Task.isCancelled else { return nil }
        // Reference: 3.5 s per lookup, 8 workers and a 6 s overall pass budget.
        let end = min(deadline, Date().addingTimeInterval(3.5))
        do {
            let text = try await Deadline.run(deadline: end) { try await fetcher.fetch("https://ipinfo.io/\(address)/country") }
            let code = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !Country.flag(code).isEmpty else { return nil }
            return code
        } catch { return nil } // Failed lookups are intentionally never cached.
    }
}
