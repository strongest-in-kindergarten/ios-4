import XCTest
@testable import RayCore
final class OrderingTests: XCTestCase {
    func configs(_ source: String, count: Int) throws -> [Config] {
        try (0..<count).map { n in var c = try XCTUnwrap(Parser.parse("vless://u\(n)@\(source)\(n).example:443?security=tls")); c.source = source; return c }
    }
    func testWeightedMixAndCap() throws {
        let one = try configs("one", count: 100), two = try configs("two", count: 40), three = try configs("three", count: 40)
        let mixed = Ordering.interleave(one + two + three, sourceOrder: ["one","two","three"])
        XCTAssertEqual(mixed.prefix(3).map(\.source), ["one", "one", "one"])
        let limited = Ordering.cap(one + two + three, limit: 20)
        XCTAssertEqual(limited.count, 20); XCTAssertEqual(limited.filter { $0.source == "one" }.count, 10)
        XCTAssertEqual(Ordering.cap(one, limit: 20).count, 20)
    }
    func testNeverTestedBeforeSeenAndCooldown() throws {
        var s = Settings(); s.testCount = 50
        let older = "vless://x@older.example:443?security=tls", fresh = "vless://y@fresh.example:443?security=tls"
        let seenID = try XCTUnwrap(Parser.parse(older)).id
        let plan = try Ordering.prepare([Candidate(link: older, source: "a"), Candidate(link: fresh, source: "b"), Candidate(link: fresh, source: "a"), Candidate(link: "vless://a@127.0.0.1:443?security=tls", source: "a")], settings: s, blocklist: Blocklist("1.2.3.0/24"), seen: [seenID], failed: [:], now: 1)
        XCTAssertEqual(plan.configs.map(\.link), [fresh, older]); XCTAssertEqual(plan.counts.unique, 2)
        XCTAssertThrowsError(try Ordering.prepare([], settings: s, blocklist: nil, seen: [], failed: [:], now: 1))
        XCTAssertEqual(Ordering.rank("a", seen: [], failed: ["a": 100], now: 101), 0)
        XCTAssertEqual(Ordering.rank("a", seen: ["a"], failed: ["a": 100], now: 101), 2)
        XCTAssertEqual(Ordering.rank("a", seen: ["a"], failed: ["a": 0], now: 7*60*60*1000), 1)
    }
}
