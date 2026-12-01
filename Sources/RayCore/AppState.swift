import Foundation

public struct AppState: Codable {
    public var settings = Settings(), results: [Config] = []
    public var lastScan = "", lastError = "", lastReport = ""
    public var lastNewLinks: [String] = [], probedIds: [String] = []
    public var failedIds: [String:Int64] = [:]
    public init() {}
    private enum CodingKeys: String, CodingKey { case settings, results, lastScan, lastError, lastReport, lastNewLinks, probedIds, failedIds }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        settings = try c.decodeIfPresent(Settings.self, forKey: .settings) ?? Settings()
        results = try c.decodeIfPresent([Config].self, forKey: .results) ?? []
        lastScan = try c.decodeIfPresent(String.self, forKey: .lastScan) ?? ""
        lastError = try c.decodeIfPresent(String.self, forKey: .lastError) ?? ""
        lastReport = try c.decodeIfPresent(String.self, forKey: .lastReport) ?? ""
        lastNewLinks = try c.decodeIfPresent([String].self, forKey: .lastNewLinks) ?? []
        probedIds = try c.decodeIfPresent([String].self, forKey: .probedIds) ?? []
        failedIds = try c.decodeIfPresent([String:Int64].self, forKey: .failedIds) ?? [:]
    }
}
/// One JSON blob and a separate blocklist key, matching the handoff shape.
/// The owner serializes access; do not persist credentials in logs or diagnostics.
public struct StateStore {
    private let defaults: UserDefaults
    private let stateKey: String, blocklistKey: String
    public init(defaults: UserDefaults = .standard, stateKey: String = "rayfinder.state", blocklistKey: String = "rayfinder.blocklist") {
        self.defaults = defaults; self.stateKey = stateKey; self.blocklistKey = blocklistKey
    }
    /// Corruption doesn't prevent launch; report it separately and don't overwrite it automatically.
    public func load() -> (state: AppState, error: String?) {
        guard let data = defaults.data(forKey: stateKey) else { return (AppState(), nil) }
        do { return (try JSONDecoder().decode(AppState.self, from: data), nil) }
        catch { return (AppState(), "Saved state could not be decoded: \(error.localizedDescription)") }
    }
    public func save(_ state: AppState) throws { defaults.set(try JSONEncoder().encode(state), forKey: stateKey) }
    public func loadBlocklist() -> String? { defaults.string(forKey: blocklistKey) }
    public func saveBlocklist(_ text: String) throws {
        guard Blocklist(text).count > 0 else { throw CoreError.message("Invalid blocklist") }
        defaults.set(text, forKey: blocklistKey)
    }
}
