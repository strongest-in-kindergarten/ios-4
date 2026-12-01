import XCTest
@testable import RayCore
final class ModelsTests: XCTestCase {
    func testSettingsAndMigration() throws {
        let initial = Settings()
        XCTAssertEqual(initial.sources.count, 15); XCTAssertEqual(initial.testCount, 2000)
        XCTAssertEqual(initial.minSpeedKbps, 200); XCTAssertEqual(initial.minSitesOk, 1)
        XCTAssertFalse(initial.requireStability); XCTAssertTrue(initial.blockPrivate); XCTAssertTrue(initial.useBlocklist)
        let absent = try JSONDecoder().decode(Settings.self, from: Data("{}".utf8))
        XCTAssertEqual(absent.testCount, 2000); XCTAssertEqual(absent.minSpeedKbps, 200)
        let migrated = try JSONDecoder().decode(Settings.self, from: Data(#"{"minSpeedKbps":500,"minSitesOk":2}"#.utf8))
        XCTAssertEqual(migrated.minSpeedKbps, 300); XCTAssertEqual(migrated.minSitesOk, 1)
        let explicit = try JSONDecoder().decode(Settings.self, from: Data(#"{"testCount":1000,"minSpeedKbps":500,"minSitesOk":1}"#.utf8))
        XCTAssertEqual(explicit.testCount, 1000); XCTAssertEqual(explicit.minSpeedKbps, 500)
        let roundtrip = try JSONDecoder().decode(Settings.self, from: JSONEncoder().encode(explicit))
        XCTAssertEqual(roundtrip.testCount, 1000)
    }
    func testSitesAndWeights() {
        XCTAssertEqual(Defaults.sourceWeight(index: 0, url: Defaults.sources[7]), 1)
        XCTAssertEqual(Defaults.sourceWeight(index: 14, url: Defaults.sources[14]), 2)
        let sites = Site.parse("Example | https://example.com | Hello\nBad | file:///hello | word")
        XCTAssertEqual(sites, [Site(key: "example", url: "https://example.com", match: "hello", label: "Example")])
    }
}
extension ModelsTests {
    func testConfigPersistenceOmitsOldAndTransientFields() throws {
        var original = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        original.country = "DE"; original.passed = true; original.updated = true
        let encoded = try JSONEncoder().encode(original)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String:Any])
        XCTAssertEqual(object["country"] as? String, "DE")
        for key in ["status", "passed", "updated"] { XCTAssertNil(object[key]) }
        let decoded = try JSONDecoder().decode(Config.self, from: encoded)
        XCTAssertEqual(decoded.id, original.id); XCTAssertEqual(decoded.link, original.link)
        XCTAssertEqual(decoded.country, "DE"); XCTAssertFalse(decoded.passed); XCTAssertFalse(decoded.updated)
        let old = try JSONDecoder().decode(Config.self, from: Data(#"{"link":"x","status":"works","outbound":{}}"#.utf8))
        XCTAssertEqual(old.country, ""); XCTAssertFalse(old.id.isEmpty)
        let new = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(old)) as? [String:Any])
        XCTAssertNil(new["status"])
    }
}
