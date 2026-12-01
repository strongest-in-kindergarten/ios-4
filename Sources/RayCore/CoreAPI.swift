import Foundation

public protocol CoreInvoker { func invoke(_ requestJSON: String) throws -> String }
public enum CoreError: LocalizedError {
    case message(String)
    public var errorDescription: String? { if case .message(let message) = self { return message }; return nil }
}
public struct PingResult { public let success: Bool, delay: Int; public let error: String }
public enum CoreAPI {
    public static func call(_ core: CoreInvoker, method: String, payload: [String:Any] = [:]) throws -> [String:Any] {
        let raw = try Canonical.stringify(["apiVersion": 3, "method": method, "payload": payload])
        guard raw.utf8.count < 16 * 1024 * 1024 else { throw CoreError.message("Oversized Xray request") }
        let response = try core.invoke(raw), data = Data(response.utf8)
        guard data.count <= 16 * 1024 * 1024, let envelope = try JSONGuard.parse(data) as? [String:Any] else { throw CoreError.message("Invalid Xray response") }
        guard envelope["success"] as? Bool == true else { throw CoreError.message(envelope["error"] as? String ?? "Xray request failed") }
        return envelope["data"] as? [String:Any] ?? [:]
    }
    public static func version(_ core: CoreInvoker) throws -> String { try call(core, method: "xrayVersion")["version"] as? String ?? "" }
    public static func convert(_ core: CoreInvoker, links: [String]) throws -> [[String:Any]] {
        let data = try call(core, method: "convertShareLinksToXrayJson", payload: ["text": links.joined(separator: "\n")])
        return data["outbounds"] as? [[String:Any]] ?? []
    }
    public static func ping(_ core: CoreInvoker, outbounds: [[String:Any]]) throws -> [PingResult] {
        // Measured on Android: 1–2s returned zero alive; 4s yielded ~79/min. API caps 5.
        guard !outbounds.isEmpty, outbounds.count <= 5 else { throw CoreError.message("pingBatch accepts 1–5 configs") }
        let configs = try outbounds.map { ["xrayJson": try Canonical.stringify(["outbounds": [$0]])] }
        let data = try call(core, method: "pingBatch", payload: ["configs": configs, "timeout": 4, "url": "http://cp.cloudflare.com/generate_204", "warm": false])
        guard let results = data["results"] as? [[String:Any]], results.count == outbounds.count else { throw CoreError.message("Incorrect probe result count") }
        return results.map { PingResult(success: $0["success"] as? Bool ?? false, delay: $0["delay"] as? Int ?? 10000, error: $0["error"] as? String ?? "") }
    }
    public static func freePorts(_ core: CoreInvoker, count: Int) throws -> [Int] {
        guard count > 0, count <= 100 else { throw CoreError.message("Invalid port count") }
        let data = try call(core, method: "getFreePorts", payload: ["count": count])
        guard let ports = data["ports"] as? [Int], ports.count == count, Set(ports).count == count, ports.allSatisfy({ (1...65535).contains($0) }) else { throw CoreError.message("Xray returned invalid or duplicate ports") }
        return ports // These are candidates, not reservations; handle bind races at start.
    }
    public static func proxyConfig(outbounds: [[String:Any]], ports: [Int]) throws -> [String:Any] {
        guard !outbounds.isEmpty, outbounds.count == ports.count, Set(ports).count == ports.count, ports.allSatisfy({ (1...65535).contains($0) }) else { throw CoreError.message("Invalid or duplicate batch ports") }
        var inbound: [[String:Any]] = [], proxies: [[String:Any]] = [], rules: [[String:Any]] = []
        for (index, port) in ports.enumerated() {
            let a = "local-http-\(index)", b = "proxy-\(index)"
            inbound.append(["tag": a, "listen": "127.0.0.1", "port": port, "protocol": "http", "settings": ["auth": "noauth"]])
            var outbound = outbounds[index]; outbound["tag"] = b; proxies.append(outbound)
            rules.append(["type": "field", "inboundTag": [a], "outboundTag": b])
        }
        return ["log": ["loglevel": "warning"], "inbounds": inbound, "outbounds": proxies, "routing": ["rules": rules]]
    }
    public static func start(_ core: CoreInvoker, outbounds: [[String:Any]], ports: [Int]) throws {
        _ = try call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(proxyConfig(outbounds: outbounds, ports: ports))])
    }
    public static func stop(_ core: CoreInvoker) throws { _ = try call(core, method: "stopXray") }
}
