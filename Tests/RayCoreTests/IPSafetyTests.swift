import XCTest
@testable import RayCore

final class IPSafetyTests: XCTestCase {
    func testPrivateAndMappedAddresses() throws {
        for ip in ["127.0.0.1", "10.3.2.1", "100.64.0.1", "192.0.0.2", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"] {
            XCTAssertTrue(try XCTUnwrap(IPAddress(ip)).isPrivate, ip)
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            XCTAssertFalse(try XCTUnwrap(IPAddress(ip)).isPrivate, ip)
        }
        XCTAssertNil(IPAddress("1.2.3.999")); XCTAssertNil(IPAddress("not-an-address"))
    }
    func testCIDRAndMappedAddress() throws {
        let list = Blocklist("#\n1.2.3.0/24\n1.2.3.128/25 # overlap\ninvalid\n")
        XCTAssertEqual(list.count, 1)
        XCTAssertTrue(list.contains(try XCTUnwrap(IPAddress("1.2.3.4"))))
        XCTAssertTrue(list.contains(try XCTUnwrap(IPAddress("::ffff:1.2.3.4"))))
        XCTAssertFalse(list.contains(try XCTUnwrap(IPAddress("1.2.4.4"))))
        XCTAssertNil(CIDR("#")); XCTAssertNil(CIDR("0.0.0.0/0"))
    }
    func testProvidedRealBlocklist() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "blocklist", withExtension: "txt", subdirectory: "Fixtures"))
        let list = Blocklist(try String(contentsOf: url, encoding: .utf8))
        XCTAssertGreaterThan(list.count, 100)
    }
}
