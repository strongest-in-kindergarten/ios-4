import Foundation

public struct Site: Codable, Equatable {
    public var key: String, url: String, match: String, label: String
    public init(key: String, url: String, match: String, label: String) {
        self.key = key; self.url = url; self.match = match; self.label = label
    }
    public static func key(_ label: String) -> String {
        var result = ""
        for scalar in label.lowercased().unicodeScalars {
            if (97...122).contains(scalar.value) || (48...57).contains(scalar.value) { result.unicodeScalars.append(scalar) }
            else if !result.isEmpty && !result.hasSuffix("_") { result.append("_") }
        }
        while result.hasSuffix("_") { result.removeLast() }
        return result.isEmpty ? "site0" : result
    }
    public static func parse(_ text: String) -> [Site] {
        text.components(separatedBy: .newlines).compactMap { line in
            let p = line.components(separatedBy: "|").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard p.count >= 3, !p[0].isEmpty, !p[2].isEmpty, p[1].hasPrefix("http://") || p[1].hasPrefix("https://") else { return nil }
            return Site(key: key(p[0]), url: p[1], match: p[2].lowercased(), label: p[0])
        }
    }
    private enum CodingKeys: String, CodingKey { case key, url, match, label }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        match = try c.decodeIfPresent(String.self, forKey: .match) ?? ""
        let title = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        label = title.isEmpty ? url : title
        let savedKey = try c.decodeIfPresent(String.self, forKey: .key) ?? ""
        key = savedKey.isEmpty ? Self.key(label) : savedKey
    }
}

public struct Settings: Codable {
    public var sources = Defaults.sources
    public var extraLinks = ""
    public var blockPrivate = true, useBlocklist = true, allowUnencrypted = false, allowInsecure = false
    public var maxResults = 30
    // Android measurements: 2,000 is a ceiling; 20-minute clock stops the scan first.
    public var testCount = 2000
    // Android measured 4x–18x noise in single 100 KB windows; gate remeasures before rejecting.
    public var minSpeedKbps = 200
    public var minSitesOk = 1, requireStability = false
    public var sites = Defaults.sites
    public var cachedBlocklistAt: Int64 = 0
    public init() {}
    private enum CodingKeys: String, CodingKey { case sources, extraLinks, blockPrivate, useBlocklist, allowUnencrypted, allowInsecure, maxResults, testCount, minSpeedKbps, minSitesOk, requireStability, sites, cachedBlocklistAt }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let saved = try c.decodeIfPresent([String].self, forKey: .sources), !saved.isEmpty, !saved.contains(where: { $0.contains("barry-far/V2ray-Config") }) { sources = Defaults.withMissingSources(saved) }
        extraLinks = try c.decodeIfPresent(String.self, forKey: .extraLinks) ?? ""
        blockPrivate = try c.decodeIfPresent(Bool.self, forKey: .blockPrivate) ?? true
        useBlocklist = try c.decodeIfPresent(Bool.self, forKey: .useBlocklist) ?? true
        allowUnencrypted = try c.decodeIfPresent(Bool.self, forKey: .allowUnencrypted) ?? false
        allowInsecure = try c.decodeIfPresent(Bool.self, forKey: .allowInsecure) ?? false
        maxResults = max(10, min(500, try c.decodeIfPresent(Int.self, forKey: .maxResults) ?? 30))
        testCount = max(50, min(20000, try c.decodeIfPresent(Int.self, forKey: .testCount) ?? 2000))
        var speed = try c.decodeIfPresent(Int.self, forKey: .minSpeedKbps) ?? 200
        var count = try c.decodeIfPresent(Int.self, forKey: .minSitesOk) ?? 1
        if speed == 500 && count == 2 { speed = 300; count = 1 }
        minSpeedKbps = max(50, min(5000, speed))
        if let saved = try c.decodeIfPresent([Site].self, forKey: .sites), !saved.isEmpty {
            let valid = saved.filter { ($0.url.hasPrefix("http://") || $0.url.hasPrefix("https://")) && !$0.match.isEmpty }
            if !valid.isEmpty { sites = valid }
        }
        minSitesOk = max(1, min(sites.count, count))
        requireStability = try c.decodeIfPresent(Bool.self, forKey: .requireStability) ?? false
        cachedBlocklistAt = try c.decodeIfPresent(Int64.self, forKey: .cachedBlocklistAt) ?? 0
    }
}
