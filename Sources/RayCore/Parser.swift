import Foundation

public enum Parser {
    private static let methods: Set<String> = ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305", "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"]
    public static func decodeBase64(_ value: String) -> Data? {
        guard value.utf8.count <= 4 * 1024 * 1024 else { return nil }
        var text = value.filter { !$0.isWhitespace }.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !text.isEmpty, text.count % 4 != 1 else { return nil }
        text += String(repeating: "=", count: (4 - text.count % 4) % 4)
        return Data(base64Encoded: text)
    }
    private static func text(_ value: Any?) -> String {
        guard let value, !(value is NSNull) else { return "" }
        if let s = value as? String { return s }
        if let n = value as? NSNumber { return n.stringValue }
        return String(describing: value)
    }
    private static func flag(_ value: String) -> Bool { ["1", "true", "yes"].contains(value.lowercased()) }
    private static func decode(_ value: String) -> String {
        // URLDecoder treats + as space in query values and user info.
        value.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? value
    }
    private static func query(_ raw: String) -> [String:String] {
        var values: [String:String] = [:]
        for pair in raw.split(separator: "&", omittingEmptySubsequences: true) {
            let fields = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            values[decode(String(fields[0])).lowercased()] = decode(fields.count > 1 ? String(fields[1]) : "")
        }
        return values
    }
    private static func validHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf16.count <= 253, host != ".", !host.hasPrefix("."), !host.hasSuffix(".") else { return false }
        let forbidden = Set("\"'`<>\\^|{}[]()".unicodeScalars.map(\.value))
        return host.unicodeScalars.allSatisfy { $0.value > 32 && $0.value < 127 && !forbidden.contains($0.value) }
    }
    private static func stream(_ p: [String:String], settings: Settings) -> [String:Any]? {
        var network = (p["net"] ?? "").lowercased()
        if network.isEmpty || network == "raw" { network = "tcp" }
        if network == "splithttp" { network = "xhttp" }
        guard ["tcp", "ws", "grpc", "xhttp", "httpupgrade"].contains(network) else { return nil }
        if network == "tcp" && (p["htype"] ?? "").lowercased() == "http" { return nil }
        let rawSecurity = (p["sec"] ?? "").lowercased(), security = rawSecurity.isEmpty ? "none" : rawSecurity
        let insecure = flag(p["insecure"] ?? "")
        var result: [String:Any] = ["network": network]
        if security == "tls" {
            guard !insecure || settings.allowInsecure else { return nil }
            let sni = p["sni"] ?? "", host = p["host"] ?? ""
            var tls: [String:Any] = ["serverName": sni.isEmpty ? host : sni]
            if insecure { tls["allowInsecure"] = true }
            if let alpn = p["alpn"], !alpn.isEmpty {
                var parts = alpn.components(separatedBy: ",")
                while parts.last == "" { parts.removeLast() } // Java String.split drops trailing empty strings.
                tls["alpn"] = parts
            }
            if let fp = p["fp"], !fp.isEmpty { tls["fingerprint"] = fp }
            result["security"] = "tls"; result["tlsSettings"] = tls
        } else if security == "reality" {
            guard let pbk = p["pbk"], !pbk.isEmpty else { return nil }
            let fp = p["fp"] ?? ""
            result["security"] = "reality"
            result["realitySettings"] = ["serverName": p["sni"] ?? "", "fingerprint": fp.isEmpty ? "chrome" : fp, "publicKey": pbk, "shortId": p["sid"] ?? "", "spiderX": p["spx"] ?? ""]
        } else if security != "none" { return nil }
        let host = p["host"] ?? "", path = p["path"] ?? "", effectivePath = path.isEmpty ? "/" : path
        switch network {
        case "ws":
            var ws: [String:Any] = ["path": effectivePath]
            if !host.isEmpty { ws["headers"] = ["Host": host] }
            result["wsSettings"] = ws
        case "httpupgrade":
            var upgrade: [String:Any] = ["path": effectivePath]
            if !host.isEmpty { upgrade["host"] = host }
            result["httpupgradeSettings"] = upgrade
        case "grpc":
            let service = p["svc"] ?? ""
            result["grpcSettings"] = ["serviceName": service.isEmpty ? path : service]
        case "xhttp":
            var x: [String:Any] = ["path": effectivePath]
            if !host.isEmpty { x["host"] = host }
            if let mode = p["mode"], !mode.isEmpty { x["mode"] = mode }
            if let extra = p["extra"], !extra.isEmpty {
                guard let parsed = try? JSONGuard.parse(Data(extra.utf8)) else { return nil }
                x["extra"] = parsed
            }
            result["xhttpSettings"] = x
        default: break
        }
        return result
    }
    public static func parse(_ link: String, settings: Settings = Settings()) -> Config? {
        guard link.utf16.count <= 3000, let sep = link.range(of: "://") else { return nil }
        let scheme = link[..<sep.lowerBound].lowercased()
        let rest = String(link[sep.upperBound...])
        if scheme == "vmess" { return vmess(link, rest: rest, settings: settings) }
        if scheme == "ss" {
            let head = String(link.prefix(600)).lowercased()
            if head.contains("pbk=") || head.contains("security=reality") || head.contains("security=tls") {
                return urlStyle(link, rest: rest, proto: "vless", settings: settings)
            }
            if head.contains("plugin=") { return nil }
            return shadowsocks(link, rest: rest, settings: settings)
        }
        if scheme == "vless" || scheme == "trojan" { return urlStyle(link, rest: rest, proto: scheme, settings: settings) }
        return nil
    }
    private static func vmess(_ link: String, rest: String, settings: Settings) -> Config? {
        guard let data = decodeBase64(rest), let dict = try? JSONGuard.parse(data) as? [String:Any] else { return nil }
        func field(_ key: String) -> String { text(dict[key]) }
        let host = field("add").trimmingCharacters(in: .whitespacesAndNewlines), port = Int(field("port")) ?? 0
        guard !host.isEmpty, (1...65535).contains(port) else { return nil }
        let p = ["net": field("net"), "sec": field("tls"), "host": field("host"), "path": field("path"), "sni": field("sni"), "alpn": field("alpn"), "fp": field("fp"), "htype": field("type"), "insecure": field("allowInsecure")]
        guard let stream = stream(p, settings: settings) else { return nil }
        let cipher = field("scy"), user: [String:Any] = ["id": field("id"), "security": cipher.isEmpty ? "auto" : cipher, "alterId": Int(field("aid")) ?? 0]
        let node: [String:Any] = ["address": host, "port": port, "users": [user]]
        return try? Config(link: link, proto: "vmess", host: host, port: port, outbound: ["protocol": "vmess", "settings": ["vnext": [node]], "streamSettings": stream])
    }
    private static func urlStyle(_ original: String, rest: String, proto: String, settings: Settings) -> Config? {
        var authority = rest.components(separatedBy: "#").first ?? ""
        let pieces = authority.components(separatedBy: "?")
        let q = query(pieces.count > 1 ? pieces.dropFirst().joined(separator: "?") : "")
        authority = (pieces.first ?? "").components(separatedBy: "/").first ?? ""
        guard let at = authority.lastIndex(of: "@") else { return nil }
        let credentials = String(authority[..<at]), hostport = String(authority[authority.index(after: at)...])
        let rawUser = credentials.components(separatedBy: ":").first ?? "", user = decode(rawUser)
        guard !user.isEmpty else { return nil }
        var host: String, port: Int = 443
        if hostport.hasPrefix("[") {
            guard let close = hostport.firstIndex(of: "]") else { return nil }
            host = String(hostport[hostport.index(after: hostport.startIndex)..<close])
            let tail = String(hostport[hostport.index(after: close)...])
            if !tail.isEmpty {
                guard tail.hasPrefix(":"), tail.count > 1, let value = Int(tail.dropFirst()), (1...65535).contains(value) else { return nil }
                port = value
            }
        } else if let colon = hostport.lastIndex(of: ":") {
            host = String(hostport[..<colon]); let suffix = String(hostport[hostport.index(after: colon)...])
            guard !suffix.isEmpty, let value = Int(suffix), (1...65535).contains(value) else { return nil }
            port = value
        } else { host = hostport }
        guard validHost(host) else { return nil }
        let insecure = flag(q["allowinsecure"] ?? "") || flag(q["insecure"] ?? "")
        var p: [String:String] = [:]
        for (destination, source) in [("net", "type"), ("sec", "security"), ("host", "host"), ("path", "path"), ("sni", "sni"), ("alpn", "alpn"), ("fp", "fp"), ("pbk", "pbk"), ("sid", "sid"), ("spx", "spx"), ("svc", "servicename"), ("htype", "headertype"), ("mode", "mode"), ("extra", "extra")] { p[destination] = q[source] ?? "" }
        p["insecure"] = insecure ? "1" : ""
        guard let stream = stream(p, settings: settings) else { return nil }
        let outbound: [String:Any]
        if proto == "vless" {
            let encryption = q["encryption"] ?? "", flow = q["flow"] ?? ""
            var userObject: [String:Any] = ["id": user, "encryption": encryption.isEmpty ? "none" : encryption]
            if !flow.isEmpty, stream["network"] as? String == "tcp", ["tls", "reality"].contains(stream["security"] as? String ?? "") { userObject["flow"] = flow }
            outbound = ["protocol": "vless", "settings": ["vnext": [["address": host, "port": port, "users": [userObject]]]], "streamSettings": stream]
        } else {
            outbound = ["protocol": "trojan", "settings": ["servers": [["address": host, "port": port, "password": user]]], "streamSettings": stream]
        }
        return try? Config(link: original, proto: proto, host: host, port: port, outbound: outbound)
    }
    private static func shadowsocks(_ original: String, rest: String, settings: Settings) -> Config? {
        var body = (rest.components(separatedBy: "#").first ?? "").components(separatedBy: "?").first ?? ""
        if !body.contains("@") { guard let data = decodeBase64(body), let decoded = String(data: data, encoding: .utf8) else { return nil }; body = decoded }
        guard let at = body.lastIndex(of: "@") else { return nil }
        var info = String(body[..<at]); let hostport = String(body[body.index(after: at)...])
        if !info.contains(":") {
            if let data = decodeBase64(info), let decoded = String(data: data, encoding: .utf8), decoded.contains(":") { info = decoded }
            else { info = decode(info) }
        }
        guard let separator = info.firstIndex(of: ":"), let colon = hostport.lastIndex(of: ":") else { return nil }
        let method = info[..<separator].lowercased(), password = String(info[info.index(after: separator)...])
        guard methods.contains(method) else { return nil }
        let host = hostport[..<colon].replacingOccurrences(of: "[", with: "").replacingOccurrences(of: "]", with: "")
        guard !host.isEmpty, let port = Int(hostport[hostport.index(after: colon)...]), (1...65535).contains(port), let stream = stream(["net":"tcp"], settings: settings) else { return nil }
        let server: [String:Any] = ["address": host, "port": port, "method": method, "password": password]
        return try? Config(link: original, proto: "ss", host: host, port: port, outbound: ["protocol":"shadowsocks", "settings":["servers":[server]], "streamSettings":stream])
    }
}
