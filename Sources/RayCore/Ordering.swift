import Foundation

public struct Candidate { public let link, source: String; public init(link: String, source: String) { self.link = link; self.source = source } }
public struct PreparationCounts { public var links = 0, parsed = 0, safe = 0, unique = 0, shortlisted = 0; public init() {} }
public struct Shortlist { public let configs: [Config], counts: PreparationCounts }
public enum Ordering {
    public static func rank(_ id: String, seen: Set<String>, failed: [String:Int64], now: Int64) -> Int {
        if !seen.contains(id) { return 0 }
        if let time = failed[id], now - time < 6 * 60 * 60 * 1000 { return 2 }
        return 1
    }
    /// Android measured a 38.7% -> 56–64% yield improvement from weighted source interleaving.
    public static func interleave(_ input: [Config], sourceOrder: [String]) -> [Config] {
        var buckets: [String:[Config]] = [:], encountered: [String] = []
        for cfg in input { if buckets[cfg.source] == nil { encountered.append(cfg.source) }; buckets[cfg.source, default: []].append(cfg) }
        var order: [String] = []
        for source in sourceOrder + encountered where buckets[source] != nil && !order.contains(source) { order.append(source) }
        var cursor: [String:Int] = [:], result: [Config] = [], more = true
        while more {
            more = false
            for (i, source) in order.enumerated() {
                let weight = Defaults.sourceWeight(index: sourceOrder.firstIndex(of: source) ?? i, url: source)
                let bucket = buckets[source] ?? []; var n = cursor[source] ?? 0
                for _ in 0..<weight where n < bucket.count { result.append(bucket[n]); n += 1; more = true }
                cursor[source] = n
            }
        }
        return result
    }
    public static func cap(_ input: [Config], limit: Int) -> [Config] {
        guard limit > 0 else { return [] }
        if input.count <= limit { return input }
        if Set(input.map(\.source)).count < 3 { return Array(input.prefix(limit)) }
        let cap = max(limit / 2, 1); var used: [String:Int] = [:], result: [Config] = []
        for cfg in input {
            if result.count >= limit { break }
            if used[cfg.source, default: 0] < cap { used[cfg.source, default: 0] += 1; result.append(cfg) }
        }
        return result
    }
    /// This stage is pure: a shortlist does not mean DNS-safe, reachable, probed or verified.
    public static func prepare(_ input: [Candidate], settings: Settings, blocklist: Blocklist?, seen: Set<String>, failed: [String:Int64], now: Int64) throws -> Shortlist {
        guard !settings.useBlocklist || (blocklist?.count ?? 0) > 0 else { throw CoreError.message("Enabled blocklist unavailable or empty") }
        var count = PreparationCounts(), linkSet = Set<String>(), ids = Set<String>(), servers = Set<String>(), safe: [Config] = []
        for candidate in input {
            guard linkSet.insert(candidate.link).inserted else { continue }
            count.links += 1
            guard var config = Parser.parse(candidate.link, settings: settings) else { continue }
            count.parsed += 1
            guard Safety.passes(config, settings: settings, blocklist: blocklist ?? Blocklist("")) else { continue }
            count.safe += 1
            let key = config.proto + "|" + config.host.lowercased() + ":" + String(config.port)
            guard ids.insert(config.id).inserted, servers.insert(key).inserted else { continue }
            config.source = candidate.source; safe.append(config)
        }
        count.unique = safe.count
        let mixed = interleave(safe, sourceOrder: settings.sources)
        var ranked: [(Int, Config, Int)] = []
        for (index, config) in mixed.enumerated() { ranked.append((index, config, rank(config.id, seen: seen, failed: failed, now: now))) }
        ranked.sort { $0.2 == $1.2 ? $0.0 < $1.0 : $0.2 < $1.2 }
        let result = cap(ranked.map { $0.1 }, limit: settings.testCount)
        count.shortlisted = result.count
        return Shortlist(configs: result, counts: count)
    }
}
