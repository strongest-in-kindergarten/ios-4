import XCTest
@testable import RayCore

private actor GeoFetcher: TextFetching {
    var urls: [String] = [], reply: String
    init(_ reply: String) { self.reply = reply }
    func fetch(_ url: String) async throws -> String { urls.append(url); return reply }
}
final class SystemGeoTests: XCTestCase {
    func testUsesLiteralIPv6AndValidatesCountry() async {
        let fetcher = GeoFetcher("DE\n"), service = SystemGeoService(fetcher: fetcher)
        let result = await service.country("2001:4860:4860::8888", deadline: Date().addingTimeInterval(2))
        XCTAssertEqual(result, "DE")
        let urls = await fetcher.urls
        XCTAssertEqual(urls, ["https://ipinfo.io/2001:4860:4860::8888/country"])
        let bad = await service.country("example.com", deadline: Date().addingTimeInterval(2))
        XCTAssertNil(bad)
        let count = await fetcher.urls.count; XCTAssertEqual(count, 1)
    }
    func testRejectsMalformedCountry() async {
        let service = SystemGeoService(fetcher: GeoFetcher("US extra"))
        let result = await service.country("8.8.8.8", deadline: Date().addingTimeInterval(2))
        XCTAssertNil(result)
    }
}
