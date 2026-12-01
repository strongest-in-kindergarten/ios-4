import Foundation

public enum Safety {
    public static func isPrivate(_ host: String) -> Bool {
        if let ip = IPAddress(host) { return ip.isPrivate }
        let lower = host.lowercased()
        return lower == "localhost" || lower.hasSuffix(".localhost") || lower.hasSuffix(".local") || lower.hasSuffix(".internal")
    }
    public static func traits(_ outbound: [String:Any]) -> [String] {
        let stream = outbound["streamSettings"] as? [String:Any] ?? [:]
        let settings = outbound["settings"] as? [String:Any] ?? [:]
        let nodes = (settings["vnext"] as? [[String:Any]]) ?? (settings["servers"] as? [[String:Any]]) ?? []
        let port = nodes.first?["port"] as? Int ?? 0
        let bucket = [80, 443, 8443, 8080].contains(port) ? String(port) : "other"
        let proto = outbound["protocol"] as? String ?? ""
        let net = stream["network"] as? String ?? "tcp", security = stream["security"] as? String ?? "none"
        var result = ["\(proto)/\(net)/\(security)/\(bucket)"]
        let tls = stream["tlsSettings"] as? [String:Any] ?? [:], reality = stream["realitySettings"] as? [String:Any] ?? [:]
        let ws = stream["wsSettings"] as? [String:Any] ?? [:], headers = ws["headers"] as? [String:Any] ?? [:]
        let upgrade = stream["httpupgradeSettings"] as? [String:Any] ?? [:], xhttp = stream["xhttpSettings"] as? [String:Any] ?? [:]
        for value in [tls["serverName"], reality["serverName"], headers["Host"], upgrade["host"], xhttp["host"]] {
            if let name = value as? String, !name.isEmpty { result.append("host:" + name.lowercased()); break }
        }
        return result
    }
    public static func passes(_ config: Config, settings: Settings, blocklist: Blocklist = Blocklist("")) -> Bool {
        let outbound = config.outbound, stream = outbound["streamSettings"] as? [String:Any] ?? [:]
        let options = outbound["settings"] as? [String:Any] ?? [:]
        let proto = outbound["protocol"] as? String ?? "", security = stream["security"] as? String ?? "none"
        let tls = stream["tlsSettings"] as? [String:Any] ?? [:], reality = stream["realitySettings"] as? [String:Any] ?? [:]
        if !settings.allowInsecure && (tls["allowInsecure"] as? Bool == true || reality["allowInsecure"] as? Bool == true) { return false }
        if !settings.allowUnencrypted {
            let node = (options["vnext"] as? [[String:Any]])?.first ?? [:]
            let user = (node["users"] as? [[String:Any]])?.first ?? [:]
            let server = (options["servers"] as? [[String:Any]])?.first ?? [:]
            if proto == "vless", security == "none", (user["encryption"] as? String ?? "none") == "none" { return false }
            if proto == "vmess", ["none", "zero"].contains(user["security"] as? String ?? "") { return false }
            if proto == "shadowsocks", ["none", "plain"].contains(server["method"] as? String ?? "") { return false }
            if proto == "trojan", security == "none" { return false }
        }
        if settings.blockPrivate && isPrivate(config.host) { return false }
        if settings.useBlocklist, let address = IPAddress(config.host), blocklist.contains(address) { return false }
        return true
    }
}
