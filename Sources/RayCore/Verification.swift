import Foundation

public struct TrafficResponse {
    public let status: Int, body: Data, bodySeconds: Double
    public init(status: Int, body: Data, bodySeconds: Double) { self.status = status; self.body = body; self.bodySeconds = bodySeconds }
}
/// Implementations must use the supplied local proxy, start the speed clock after
/// response headers, bound response sizes and never silently fall back to direct.
public protocol TrafficClient {
    func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse?
}
public enum VerifyRejection: String { case http, speed, sites, stability }
public struct VerifyOutcome {
    public let passed: Bool, rejection: VerifyRejection?, speedKbps: Double?, sites: [String]
    public let speedRetries: Int, speedRescued: Bool, sitesRescued: Bool, noSpeedSample: Bool
}
public enum Verification {
    public static let primary = "http://cp.cloudflare.com/generate_204"
    public static let alternate = "http://www.gstatic.com/generate_204"
    public static let httpsRecheck = "https://cp.cloudflare.com/generate_204"
    public static let speedURL = "https://speed.cloudflare.com/__down?bytes=100000"
    private struct Sample { let kbps: Double?, bytes: Int }
    private static func check204(_ client: TrafficClient, url: String) async -> Bool {
        guard let response = await client.fetch(url, limit: 1, timeout: 6) else { return false }
        return response.status == 204 && response.body.isEmpty
    }
    private static func site(_ client: TrafficClient, site: Site) async -> Bool {
        guard let response = await client.fetch(site.url, limit: 16384, timeout: 5), response.status == 200 else { return false }
        return String(decoding: response.body.prefix(16384), as: UTF8.self).lowercased().contains(site.match.lowercased())
    }
    private static func window(_ client: TrafficClient) async -> Sample {
        guard let r = await client.fetch(speedURL, limit: 100000, timeout: 8), r.status == 200 else { return Sample(kbps: nil, bytes: 0) }
        let size = min(r.body.count, 100000)
        // Android measurements: <30 KB is no sample; calculate over up to 100 KB after headers.
        guard size >= 30000, r.bodySeconds.isFinite, r.bodySeconds > 0 else { return Sample(kbps: nil, bytes: size) }
        let kbps = Double(size) * 8 / r.bodySeconds / 1000
        guard kbps.isFinite else { return Sample(kbps: nil, bytes: size) }
        return Sample(kbps: kbps, bytes: size)
    }
    private static func speed(_ client: TrafficClient) async -> (Double?, Int) {
        let first = await window(client)
        if first.bytes >= 100000, let speed = first.kbps { return (speed, 0) }
        // Repeated Android measurements show stalled/bursty 100 KB windows; retain better sample.
        let second = await window(client)
        return (better(first.kbps, second.kbps), 1)
    }
    private static func better(_ a: Double?, _ b: Double?) -> Double? {
        switch (a,b) { case (let a?, let b?): return max(a,b); case (let a?, nil): return a; case (nil, let b?): return b; default: return nil }
    }
    public static func check(_ client: TrafficClient, settings: Settings) async -> VerifyOutcome {
        async let primary = check204(client, url: primary)
        async let alternate = check204(client, url: alternate)
        let (ok1, ok2) = await (primary, alternate)
        guard ok1 || ok2 else { return VerifyOutcome(passed: false, rejection: .http, speedKbps: nil, sites: [], speedRetries: 0, speedRescued: false, sitesRescued: false, noSpeedSample: false) }
        async let reading = speed(client)
        let firstSites: [String] = await withTaskGroup(of: (Int,Bool).self) { group in
            for (i, value) in settings.sites.enumerated() { group.addTask { (i, await site(client, site: value)) } }
            var passed: Set<Int> = []
            for await (i, ok) in group where ok { passed.insert(i) }
            return settings.sites.enumerated().filter { passed.contains($0.offset) }.map { $0.element.key }
        }
        let initial = await reading; var measured = initial.0, retries = initial.1, rescued = false
        if measured == nil || measured! < Double(settings.minSpeedKbps) {
            let recheck = await speed(client); retries += recheck.1; measured = better(measured, recheck.0)
            rescued = measured.map { $0 >= Double(settings.minSpeedKbps) } ?? false
        }
        guard let measured, measured >= Double(settings.minSpeedKbps) else {
            return VerifyOutcome(passed: false, rejection: .speed, speedKbps: measured, sites: firstSites, speedRetries: retries, speedRescued: false, sitesRescued: false, noSpeedSample: measured == nil)
        }
        if settings.requireStability {
            let stable = await check204(client, url: httpsRecheck)
            if !stable { return VerifyOutcome(passed: false, rejection: .stability, speedKbps: measured, sites: firstSites, speedRetries: retries, speedRescued: rescued, sitesRescued: false, noSpeedSample: false) }
        }
        var sites = firstSites, sitesRescued = false
        if sites.count < settings.minSitesOk {
            // Calm retry after competing speed/site requests complete.
            for item in settings.sites where !sites.contains(item.key) {
                if await site(client, site: item) { sites.append(item.key); sitesRescued = true }
            }
        }
        guard sites.count >= settings.minSitesOk else { return VerifyOutcome(passed: false, rejection: .sites, speedKbps: measured, sites: sites, speedRetries: retries, speedRescued: rescued, sitesRescued: sitesRescued, noSpeedSample: false) }
        return VerifyOutcome(passed: true, rejection: nil, speedKbps: measured, sites: sites, speedRetries: retries, speedRescued: rescued, sitesRescued: sitesRescued, noSpeedSample: false)
    }
}
