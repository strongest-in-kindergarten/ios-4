import XCTest
@testable import RayCore
final class SourceTextTests: XCTestCase {
    func testBoundedUnwrapAndExtraction() {
        let value = "vmess://abc\nvless://id@example.com:443?security=tls#n"
        let once = Data(value.utf8).base64EncodedString(), twice = Data(once.utf8).base64EncodedString()
        XCTAssertEqual(SourceText.extract(value).count, 2); XCTAssertEqual(SourceText.extract(once).count, 2); XCTAssertEqual(SourceText.extract(twice).count, 2)
        XCTAssertTrue(SourceText.extract("\n \t").isEmpty)
        XCTAssertTrue(SourceText.extract("xxvless://id@example.com:443").isEmpty)
        XCTAssertEqual(SourceText.extract("vless://a@b.com:1,vless://c@d.com:2").count, 2)
        XCTAssertEqual(SourceText.extract("vless://a@b.com:1;vless://c@d.com:2").count, 2)
        XCTAssertTrue(SourceText.extract("vless://id@e.com:443?a=1&amp;b=2")[0].contains("&b=2"))
        XCTAssertNil(Parser.decodeBase64(String(repeating: "A", count: 4*1024*1024+1)))
    }
    func testMirrors() {
        let url = Defaults.sources[5]; let mirrors = SourceText.mirrors(url)
        XCTAssertEqual(mirrors.count, 4); XCTAssertTrue(mirrors[1].contains("@main/output_iran/"))
        XCTAssertEqual(SourceText.mirrors("https://example.com/list"), ["https://example.com/list"])
    }
}
