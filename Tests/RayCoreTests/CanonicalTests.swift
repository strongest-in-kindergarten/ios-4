import XCTest
@testable import RayCore
final class CanonicalTests: XCTestCase {
    func testStableCanonicalAndEscape() throws {
        XCTAssertEqual(try Canonical.stringify(["b": [true, 2], "a": "/hello\n"] as [String:Any]), #"{"a":"/hello\n","b":[true,2]}"#)
        XCTAssertEqual(try Canonical.endpointKey(["b": 2, "a": 1]), try Canonical.endpointKey(["a": 1, "b": 2]))
        XCTAssertEqual(try Canonical.stringify("\u{8}\u{c}"), #""\u0008\u000c""#)
    }
    func testGuard() throws {
        XCTAssertThrowsError(try JSONGuard.parse(Data((String(repeating: "[", count: 65) + "1" + String(repeating: "]", count: 65)).utf8)))
        let data = try JSONSerialization.data(withJSONObject: ["quote": "[ \" ]"])
        XCTAssertNotNil(try JSONGuard.parse(data))
    }
}
