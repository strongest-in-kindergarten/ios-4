import XCTest
@testable import RayCore
final class RenameTests: XCTestCase {
    func testFragmentNamesAndOriginalNeverChanges() throws {
        var config = try XCTUnwrap(Parser.parse("vless://uuid@1.2.3.4:443?security=tls#OLD"))
        let old = config.link; config.sitesOk = ["youtube", "twitch"]; config.country = "DE"
        XCTAssertEqual(Rename.name(config, sites: Defaults.sites), "YT · TWITCH DE 🇩🇪")
        let link = Rename.link(config, sites: Defaults.sites)
        XCTAssertTrue(link.contains("%20")); XCTAssertFalse(link.contains("#OLD")); XCTAssertFalse(link.contains("+"))
        XCTAssertEqual(Parser.parse(link)?.id, config.id); XCTAssertEqual(config.link, old)
        config.sitesOk = []; config.country = ""
        XCTAssertEqual(Rename.link(config, sites: Defaults.sites), old)
    }
    func testVMessOtherFieldsPreservedInOrder() throws {
        let json = #"{ "v":"2", "ps":"old", "add":"1.1.1.1", "port":"443", "id":"abc", "net":"ws", "z":{"str":"x,}y","n":1.00} }"#
        var config = try XCTUnwrap(Parser.parse("vmess://" + Data(json.utf8).base64EncodedString()))
        config.sitesOk = ["youtube"]; config.country = "DE"
        let exported = Rename.link(config, sites: Defaults.sites)
        let decoded = try XCTUnwrap(Parser.decodeBase64(String(exported.dropFirst(8))))
        let text = try XCTUnwrap(String(data: decoded, encoding: .utf8))
        XCTAssertEqual(text, json.replacingOccurrences(of: #""old""#, with: #""YT DE 🇩🇪""#))
        XCTAssertEqual(Parser.parse(exported)?.id, config.id)
    }
    func testMissingPSAndMislabeledVless() throws {
        let json = #"{"add":"1.1.1.1","port":"443","id":"abc","net":"ws"}"#
        var config = try XCTUnwrap(Parser.parse("vmess://" + Data(json.utf8).base64EncodedString()))
        config.country = "US"
        let link = Rename.link(config, sites: Defaults.sites), bytes = try XCTUnwrap(Parser.decodeBase64(String(link.dropFirst(8))))
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String:Any]); XCTAssertEqual(result["ps"] as? String, "US 🇺🇸")
        var mislabeled = try XCTUnwrap(Parser.parse("ss://id@example.com:443?security=tls")); mislabeled.country = "DE"
        let export = Rename.link(mislabeled, sites: Defaults.sites)
        XCTAssertTrue(export.hasPrefix("vless://")); XCTAssertTrue(mislabeled.link.hasPrefix("ss://")); XCTAssertEqual(Parser.parse(export)?.id, mislabeled.id)
    }
    func testFlagAndLimits() throws {
        XCTAssertEqual(Country.badge("DE"), "🇩🇪 DE"); XCTAssertEqual(Country.flag("de"), ""); XCTAssertEqual(Country.flag("D"), "")
        var config = try XCTUnwrap(Parser.parse("vless://a@example.com:443?security=tls"))
        config.sitesOk = Defaults.sites.map(\.key); config.country = "DE"
        let name = Rename.name(config, sites: Defaults.sites)
        XCTAssertTrue(name.contains("+2")); XCTAssertTrue(name.hasSuffix("DE 🇩🇪")); XCTAssertLessThanOrEqual(name.utf16.count, 42)
    }
}
