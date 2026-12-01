import Foundation

/// Implementations must complete by deadline, respond to cancellation, and never
/// send a hostname to the country endpoint (ipinfo expects literal addresses).
public protocol GeoService {
    func resolve(_ hostname: String, deadline: Date) async -> [String]
    func country(_ address: String, deadline: Date) async -> String?
}
/// Per-address cache shared across passes; failures never become "no country" entries.
public actor Geo {
    private var cache: [String:String] = [:]
    private var inFlight: [String:Task<String?, Never>] = [:]
    public init() {}
    private func country(address: String, service: GeoService, deadline: Date) async -> String? {
        guard IPAddress(address) != nil, Date() < deadline, !Task.isCancelled else { return nil }
        if let result = cache[address] { return result }
        if let task = inFlight[address] {
            guard let value = await task.value?.trimmingCharacters(in: .whitespacesAndNewlines), !Country.flag(value).isEmpty else { return nil }
            return value
        }
        let task = Task { await service.country(address, deadline: deadline) }
        inFlight[address] = task
        let raw = await task.value; inFlight.removeValue(forKey: address)
        guard let value = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !Country.flag(value).isEmpty else { return nil }
        if cache.count > 4000 { cache.removeAll() }
        cache[address] = value
        return value
    }
    private func lookup(_ config: Config, service: GeoService, deadline: Date) async -> String? {
        guard Date() < deadline, !Task.isCancelled else { return nil }
        let address: String
        if IPAddress(config.host) != nil { address = config.host }
        else { guard let first = await service.resolve(config.host, deadline: deadline).first, IPAddress(first) != nil else { return nil }; address = first }
        return await country(address: address, service: service, deadline: deadline)
    }
    /// Android measured 120 addresses in 1s with 8 workers. Never block scanning:
    /// caller runs this only after verification; total scheduling budget is 6s.
    public func fill(_ configs: [Config], service: GeoService, deadline: Date = Date().addingTimeInterval(6)) async -> [Config] {
        var output = configs
        let todo = configs.indices.filter { configs[$0].country.isEmpty }
        await withTaskGroup(of: (Int,String?).self) { group in
            var next = 0
            func submit(_ index: Int) {
                let config = configs[index]
                group.addTask { (index, await self.lookup(config, service: service, deadline: deadline)) }
            }
            while next < min(8, todo.count), Date() < deadline, !Task.isCancelled { submit(todo[next]); next += 1 }
            while let (index, country) = await group.next() {
                if let country { output[index].country = country }
                if next < todo.count && Date() < deadline && !Task.isCancelled { submit(todo[next]); next += 1 }
            }
        }
        return output
    }
}
