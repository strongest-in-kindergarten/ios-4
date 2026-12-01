import XCTest
@testable import RayCore
final class EndpointSafetyTests: XCTestCase {
    func testMixedOrUnresolvedDNSTreatedAsUnsafe() throws {
        let s = Settings(), list = Blocklist("1.2.3.0/24"), config = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls&type=ws"))
        XCTAssertThrowsError(try EndpointSafety.pin(config, addresses: [], settings: s, blocklist: list))
        XCTAssertThrowsError(try EndpointSafety.pin(config, addresses: ["8.8.8.8", "127.0.0.1"], settings: s, blocklist: list))
        XCTAssertThrowsError(try EndpointSafety.pin(config, addresses: ["1.2.3.4"], settings: s, blocklist: list))
        XCTAssertThrowsError(try EndpointSafety.pin(config, addresses: ["8.8.8.8"], settings: s, blocklist: nil))
        let result = try EndpointSafety.pin(config, addresses: ["8.8.8.8"], settings: s, blocklist: list)
        let node = try XCTUnwrap(((result.outbound["settings"] as? [String:Any])?["vnext"] as? [[String:Any]])?.first)
        XCTAssertEqual(node["address"] as? String, "8.8.8.8")
        let stream = try XCTUnwrap(result.outbound["streamSettings"] as? [String:Any])
        XCTAssertEqual((stream["tlsSettings"] as? [String:Any])?["serverName"] as? String, "example.com")
        XCTAssertEqual(((stream["wsSettings"] as? [String:Any])?["headers"] as? [String:String])?["Host"], "example.com")
        XCTAssertEqual(result.original.id, config.id); XCTAssertEqual(result.original.link, config.link)
    }
    func testUnvettedSecondEndpointRejected() throws {
        let link = "vless://id@example.com:443?security=tls&type=xhttp&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22127.0.0.1%22%7D%7D"
        let config = try XCTUnwrap(Parser.parse(link))
        XCTAssertThrowsError(try EndpointSafety.pin(config, addresses: ["8.8.8.8"], settings: Settings(), blocklist: Blocklist("1.2.3.0/24")))
    }
}
