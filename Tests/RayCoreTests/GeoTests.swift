import XCTest
@testable import RayCore
private actor FakeGeo: GeoService {
    var queries: [String:Int] = [:], failFirst = false
    init(failFirst: Bool = false) { self.failFirst = failFirst }
    func resolve(_ hostname: String, deadline: Date) async -> [String] { ["8.8.8.8"] }
    func country(_ address: String, deadline: Date) async -> String? {
        queries[address, default: 0] += 1
        try? await Task.sleep(nanoseconds: 10_000_000)
        if failFirst && queries[address] == 1 { return nil }
        return address.contains(":") ? "DE" : "US"
    }
    func count(_ address: String) -> Int { queries[address, default: 0] }
}
final class GeoTests: XCTestCase {
    func testIPv6AndDeduplicatedCache() async throws {
        let v6 = try XCTUnwrap(Parser.parse("vless://id@[2606:4700:4700::1111]:443?security=tls"))
        let a = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        let b = try XCTUnwrap(Parser.parse("trojan://id@another.example:443?security=tls"))
        let geo = Geo(), fake = FakeGeo()
        let result = await geo.fill([v6,a,b], service: fake)
        XCTAssertEqual(result.map(\.country), ["DE","US","US"])
        let v6count = await fake.count("2606:4700:4700::1111"), shared = await fake.count("8.8.8.8")
        XCTAssertEqual(v6count, 1); XCTAssertEqual(shared, 1)
        let cached = await geo.fill([a], service: fake); XCTAssertEqual(cached[0].country, "US")
        let final = await fake.count("8.8.8.8"); XCTAssertEqual(final, 1)
    }
    func testFailedLookupIsNotCached() async throws {
        let c = try XCTUnwrap(Parser.parse("vless://id@8.8.8.8:443?security=tls")), geo = Geo(), fake = FakeGeo(failFirst: true)
        let first = await geo.fill([c], service: fake); XCTAssertEqual(first[0].country, "")
        let second = await geo.fill([c], service: fake); XCTAssertEqual(second[0].country, "US")
        let calls = await fake.count("8.8.8.8"); XCTAssertEqual(calls, 2)
    }
}
