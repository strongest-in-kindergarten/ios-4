import XCTest
@testable import RayCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

private func fixtureBind(_ fd: Int32, _ addr: UnsafePointer<sockaddr>, _ len: socklen_t) -> Int32 {
    #if canImport(Darwin)
    return Darwin.bind(fd, addr, len)
    #else
    return Glibc.bind(fd, addr, len)
    #endif
}

final class SystemNetworkTests: XCTestCase {
    func testResolverHandlesLiteralsAndLocalName() async {
        let resolver = SystemResolver(), deadline = Date().addingTimeInterval(5)
        let ipv4 = await resolver.resolve("8.8.8.8", deadline: deadline)
        let ipv6 = await resolver.resolve("2001:4860:4860::8888", deadline: deadline)
        XCTAssertEqual(ipv4, ["8.8.8.8"]); XCTAssertEqual(ipv6, ["2001:4860:4860::8888"])
        let localhost = await resolver.resolve("localhost", deadline: deadline)
        XCTAssertFalse(localhost.isEmpty); XCTAssertTrue(localhost.allSatisfy { IPAddress($0)?.isPrivate == true })
        let expired = await resolver.resolve("example.com", deadline: Date().addingTimeInterval(-1))
        XCTAssertTrue(expired.isEmpty)
    }
    func testTCPConnectUsesLiteralOnlyAndConnectsToLocalFixture() async throws {
        #if canImport(Darwin)
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        #else
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #endif
        XCTAssertGreaterThanOrEqual(fd, 0); guard fd >= 0 else { return }; defer { close(fd) }
        var address = sockaddr_in()
        #if canImport(Darwin)
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        #endif
        address.sin_family = sa_family_t(AF_INET); address.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        XCTAssertEqual(withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { fixtureBind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }, 0)
        XCTAssertEqual(listen(fd, 2), 0)
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        XCTAssertEqual(withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &size) } }, 0)
        let port = Int(UInt16(bigEndian: address.sin_port)), tcp = SystemTCP()
        let connected = await tcp.connect(address: "127.0.0.1", port: port, deadline: Date().addingTimeInterval(3))
        XCTAssertTrue(connected)
        let byName = await tcp.connect(address: "localhost", port: port, deadline: Date().addingTimeInterval(3))
        XCTAssertFalse(byName, "TCP must never perform unchecked DNS")
        let expired = await tcp.connect(address: "127.0.0.1", port: port, deadline: Date().addingTimeInterval(-1))
        XCTAssertFalse(expired)
    }
}
