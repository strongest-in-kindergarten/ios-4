import XCTest
@testable import RayCore
final class AppStateTests: XCTestCase {
    func testStateRoundTripAndCorruption() throws {
        let name = UUID().uuidString, defaults = try XCTUnwrap(UserDefaults(suiteName: name)); defer { defaults.removePersistentDomain(forName: name) }
        let store = StateStore(defaults: defaults); XCTAssertNil(store.load().error)
        var state = AppState(); state.settings.testCount = 1200; state.probedIds = ["abc"]
        var config = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls")); config.country = "US"; state.results = [config]
        try store.save(state); let restored = store.load()
        XCTAssertNil(restored.error); XCTAssertEqual(restored.state.probedIds, ["abc"]); XCTAssertEqual(restored.state.results.first?.country, "US")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(defaults.data(forKey: "rayfinder.state"))) as? [String:Any])
        XCTAssertNil(json["statuses"]); XCTAssertNil(json["cachedBlocklist"])
        XCTAssertThrowsError(try store.saveBlocklist("#invalid")); try store.saveBlocklist("1.2.3.0/24")
        XCTAssertEqual(store.loadBlocklist(), "1.2.3.0/24")
        defaults.set(Data("{bad".utf8), forKey: "rayfinder.state")
        XCTAssertNotNil(store.load().error); XCTAssertEqual(defaults.data(forKey: "rayfinder.state"), Data("{bad".utf8))
    }
}
