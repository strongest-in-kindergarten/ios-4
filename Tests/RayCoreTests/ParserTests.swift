import XCTest
@testable import RayCore
final class ParserTests: XCTestCase {
    func testTransportsAndCredentials() throws {
        let ws = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls&type=ws&path=%2Fchat&host=cdn.example.com&sni=sni.example.com#my%20phone"))
        let stream = try XCTUnwrap(ws.outbound["streamSettings"] as? [String:Any])
        let webSocket = try XCTUnwrap(stream["wsSettings"] as? [String:Any])
        XCTAssertEqual(webSocket["path"] as? String, "/chat")
        XCTAssertEqual((webSocket["headers"] as? [String:String])?["Host"], "cdn.example.com")
        XCTAssertEqual((stream["tlsSettings"] as? [String:Any])?["serverName"] as? String, "sni.example.com")
        XCTAssertTrue(ws.traits.contains("host:sni.example.com")); XCTAssertTrue(Safety.passes(ws, settings: Settings()))
        let reality = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=reality&pbk=abc123&sid=def&sni=www.microsoft.com&type=tcp"))
        XCTAssertEqual(((reality.outbound["streamSettings"] as? [String:Any])?["realitySettings"] as? [String:Any])?["publicKey"] as? String, "abc123")
        let grpc = try XCTUnwrap(Parser.parse("trojan://pass@example.com:443?security=tls&type=grpc&serviceName=myservice"))
        XCTAssertEqual(((grpc.outbound["streamSettings"] as? [String:Any])?["grpcSettings"] as? [String:Any])?["serviceName"] as? String, "myservice")
        XCTAssertEqual(Parser.parse("ss://aes-256-gcm:pass@example.net:8388#n")?.host, "example.net")
        let wrongScheme = "ss://id@example.com:443?security=tls&pbk=abc&type=tcp"
        XCTAssertEqual(Parser.parse(wrongScheme)?.proto, "vless")
        XCTAssertEqual(Parser.parse(wrongScheme)?.link, wrongScheme) // stored source link remains untouched
        XCTAssertNil(Parser.parse("vless://id@example.com:?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@[2001:db8::1]:?security=tls"))
        XCTAssertEqual(Parser.parse("vless://id@example.com?security=tls")?.port, 443)
        XCTAssertNotNil(Parser.parse("vless://id@[2001:db8::1]:443?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:0?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:99999?security=tls"))
        XCTAssertNil(Parser.parse("vless://id@example.com:443?security=tls&type=tcp&headerType=http"))
        XCTAssertNil(Parser.parse("vless://id@example.com:443?security=tls&allowInsecure=1"))
        let json = #"{"v":"2","add":"example.org","port":"443","id":"b831381d-6324-4d53-ad4f-8cda48b30811","aid":"0","net":"ws","type":"none","host":"cdn.example.org","path":"/ws","tls":"tls","sni":"example.org"}"#
        XCTAssertEqual(Parser.parse("vmess://" + Data(json.utf8).base64EncodedString())?.proto, "vmess")
        XCTAssertFalse(Safety.passes(try XCTUnwrap(Parser.parse("vless://id@127.0.0.1:443?security=tls")), settings: Settings()))
    }
    func testRealAndroidOracle() throws {
        let base = try XCTUnwrap(Bundle.module.url(forResource: "android-oracle", withExtension: "json", subdirectory: "Fixtures"))
        let block = try XCTUnwrap(Bundle.module.url(forResource: "blocklist", withExtension: "txt", subdirectory: "Fixtures"))
        let rows = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: base)) as? [[String:Any]])
        let list = Blocklist(try String(contentsOf: block, encoding: .utf8))
        var mismatches: [String] = []
        for (index, row) in rows.enumerated() {
            let link = try XCTUnwrap(row["link"] as? String), expected = row["id"] as? String
            let parsed = Parser.parse(link)
            if parsed?.id != expected || parsed?.host != (row["host"] as? String) || parsed?.port != (row["port"] as? Int) || parsed?.proto != (row["protocol"] as? String) || parsed.map({ Safety.passes($0, settings: Settings(), blocklist: list) }) != (row["safe"] as? Bool) {
                if mismatches.count < 12 { mismatches.append("\(index): expected=\(expected ?? "nil") actual=\(parsed?.id ?? "nil") \(String(link.prefix(200)))") }
            }
        }
        XCTAssertGreaterThan(rows.count, 1000)
        XCTAssertTrue(mismatches.isEmpty, mismatches.joined(separator: "\n"))
    }
}
