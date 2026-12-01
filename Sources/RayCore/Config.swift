import Foundation

/// Original published link remains untouched; presentation names are export-only.
public struct Config: Codable {
    public let link: String
    public var source: String
    public let proto: String
    public let host: String
    public let port: Int
    public let outbound: [String:Any]
    public private(set) var id: String
    public var traits: [String]
    public var pingMs = 0
    public var speedKbps: Double = 0
    public var sitesOk: [String] = []
    public var country = ""
    public var addedAt = Int64(Date().timeIntervalSince1970 * 1000)
    public var passed = false, updated = false
    public init(link: String, source: String = "", proto: String, host: String, port: Int, outbound: [String:Any]) throws {
        self.link = link; self.source = source; self.proto = proto; self.host = host; self.port = port; self.outbound = outbound
        id = try Canonical.endpointKey(outbound)
        traits = Safety.traits(outbound)
    }
    private enum CodingKeys: String, CodingKey {
        case link, source, proto = "protocol", host, port, outbound, traits, id, pingMs, speedKbps, sitesOk, country, addedAt
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        link = try c.decodeIfPresent(String.self, forKey: .link) ?? ""
        source = try c.decodeIfPresent(String.self, forKey: .source) ?? ""
        proto = try c.decodeIfPresent(String.self, forKey: .proto) ?? ""
        host = try c.decodeIfPresent(String.self, forKey: .host) ?? ""
        port = try c.decodeIfPresent(Int.self, forKey: .port) ?? 0
        outbound = (try c.decodeIfPresent([String:JSONValue].self, forKey: .outbound) ?? [:]).mapValues(\.any)
        let savedID = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        id = savedID.isEmpty ? (try Canonical.endpointKey(outbound)) : savedID
        traits = try c.decodeIfPresent([String].self, forKey: .traits) ?? []
        pingMs = try c.decodeIfPresent(Int.self, forKey: .pingMs) ?? 0
        speedKbps = try c.decodeIfPresent(Double.self, forKey: .speedKbps) ?? 0
        sitesOk = try c.decodeIfPresent([String].self, forKey: .sitesOk) ?? []
        country = try c.decodeIfPresent(String.self, forKey: .country) ?? ""
        addedAt = try c.decodeIfPresent(Int64.self, forKey: .addedAt) ?? 0
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(link, forKey: .link); try c.encode(source, forKey: .source); try c.encode(proto, forKey: .proto)
        try c.encode(host, forKey: .host); try c.encode(port, forKey: .port)
        try c.encode(outbound.mapValues { try JSONValue(any: $0) }, forKey: .outbound)
        try c.encode(traits, forKey: .traits); try c.encode(id, forKey: .id); try c.encode(pingMs, forKey: .pingMs)
        try c.encode(speedKbps, forKey: .speedKbps); try c.encode(sitesOk, forKey: .sitesOk)
        try c.encode(country, forKey: .country); try c.encode(addedAt, forKey: .addedAt)
    }

}
