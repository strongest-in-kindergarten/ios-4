import Foundation

public struct PinnedCandidate {
    public let original: Config
    public let address: String
    /// Only use this checked outbound for probes and verification.
    public let outbound: [String:Any]
}
public enum EndpointSafety {
    /// Refuse DNS failure, invalid/mixed answers, and forbidden addresses. Pin the
    /// dial address so the core cannot resolve it again after safety screening.
    public static func pin(_ config: Config, addresses: [String], settings: Settings, blocklist: Blocklist?) throws -> PinnedCandidate {
        guard !settings.useBlocklist || (blocklist?.count ?? 0) > 0 else { throw CoreError.message("Enabled blocklist unavailable") }
        guard Safety.passes(config, settings: settings, blocklist: blocklist ?? Blocklist("")) else { throw CoreError.message("Unsafe endpoint") }
        guard !addresses.isEmpty else { throw CoreError.message("DNS failed or returned no addresses") }
        for value in addresses {
            guard let ip = IPAddress(value), (!settings.blockPrivate || !ip.isPrivate), (!settings.useBlocklist || !(blocklist?.contains(ip) ?? true)) else { throw CoreError.message("DNS returned a forbidden address") }
        }
        if let literal = IPAddress(config.host) {
            guard addresses.allSatisfy({ IPAddress($0)?.bytes == literal.bytes }) else { throw CoreError.message("Literal IP changed unexpectedly") }
        }
        var ob = config.outbound
        guard var outboundSettings = ob["settings"] as? [String:Any] else { throw CoreError.message("Missing outbound settings") }
        let key = outboundSettings["vnext"] != nil ? "vnext" : "servers"
        guard var endpoints = outboundSettings[key] as? [[String:Any]], endpoints.count == 1,
              (endpoints[0]["address"] as? String)?.lowercased() == config.host.lowercased(),
              endpoints[0]["port"] as? Int == config.port else { throw CoreError.message("Unexpected endpoint structure") }
        endpoints[0]["address"] = addresses[0]; outboundSettings[key] = endpoints; ob["settings"] = outboundSettings
        guard var stream = ob["streamSettings"] as? [String:Any] else { throw CoreError.message("Missing stream settings") }
        let network = stream["network"] as? String ?? "tcp", security = stream["security"] as? String ?? "none"
        guard ["tcp", "ws", "grpc", "httpupgrade", "xhttp"].contains(network) else { throw CoreError.message("Unsupported transport") }
        if network == "xhttp", let x = stream["xhttpSettings"] as? [String:Any], x["extra"] != nil {
            // XHTTP extras can contain a separately dialed downloadSettings destination.
            // Reject until every potential secondary dial target is vetted and pinned.
            throw CoreError.message("XHTTP extra has not been safety-vetted")
        }
        if security == "tls" || security == "reality" {
            let key = security == "tls" ? "tlsSettings" : "realitySettings"
            var options = stream[key] as? [String:Any] ?? [:]
            if (options["serverName"] as? String ?? "").isEmpty { options["serverName"] = config.host }
            stream[key] = options
        }
        if network == "ws" {
            var ws = stream["wsSettings"] as? [String:Any] ?? [:], headers = ws["headers"] as? [String:String] ?? [:]
            if !headers.keys.contains(where: { $0.lowercased() == "host" }) { headers["Host"] = config.host }
            ws["headers"] = headers; stream["wsSettings"] = ws
        }
        if network == "grpc" {
            var grpc = stream["grpcSettings"] as? [String:Any] ?? [:]
            if (grpc["authority"] as? String ?? "").isEmpty { grpc["authority"] = config.host }
            stream["grpcSettings"] = grpc
        }
        if network == "httpupgrade" || network == "xhttp" {
            let key = network == "xhttp" ? "xhttpSettings" : "httpupgradeSettings"
            var options = stream[key] as? [String:Any] ?? [:]
            if (options["host"] as? String ?? "").isEmpty { options["host"] = config.host }
            stream[key] = options
        }
        ob["streamSettings"] = stream
        return PinnedCandidate(original: config, address: addresses[0], outbound: ob)
    }
}
