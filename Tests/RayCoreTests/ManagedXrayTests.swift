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

private final class FakeCore: CoreInvoker, @unchecked Sendable {
    let lock = NSLock(), started = DispatchSemaphore(value: 0)
    let port: Int
    private var runCount = 0, stopCount = 0
    init(port: Int) { self.port = port }
    var counts: (Int, Int) { lock.lock(); defer { lock.unlock() }; return (runCount, stopCount) }
    func invoke(_ requestJSON: String) throws -> String {
        let root = try JSONSerialization.jsonObject(with: Data(requestJSON.utf8)) as! [String:Any]
        let method = root["method"] as! String
        var data: [String:Any] = [:]
        if method == "getFreePorts" { data = ["ports": [port]] }
        if method == "runXray" {
            lock.lock(); runCount += 1; let first = runCount == 1; lock.unlock()
            if first { started.signal(); usleep(300_000) }
        }
        if method == "stopXray" { lock.lock(); stopCount += 1; lock.unlock() }
        return try Canonical.stringify(["success": true, "data": data, "error": ""])
    }
}
final class ManagedXrayTests: XCTestCase {
    func testLateNativeStartIsCleanedUpAndCannotOverlapNextStart() async throws {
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
        XCTAssertEqual(listen(fd, 4), 0)
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        XCTAssertEqual(withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &size) } }, 0)
        let port = Int(UInt16(bigEndian: address.sin_port))
        let core = FakeCore(port: port), engine = ManagedXray(core: core)
        var settings = Settings(); settings.useBlocklist = false
        let c = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        let candidate = try EndpointSafety.pin(c, addresses: ["8.8.8.8"], settings: settings, blocklist: nil)
        let first = Task { try? await engine.start([candidate], deadline: Date().addingTimeInterval(0.1)) }
        XCTAssertEqual(core.started.wait(timeout: .now() + 2), .success)
        let expired = await first.value
        XCTAssertNil(expired)
        let second = try? await engine.start([candidate], deadline: Date().addingTimeInterval(1))
        XCTAssertNil(second, "A late native start must not overlap a new managed instance")
        XCTAssertEqual(core.counts.0, 1)
        try await Task.sleep(nanoseconds: 400_000_000)
        XCTAssertEqual(core.counts.1, 1, "The timed-out start must eventually be stopped")
        let third = try await engine.start([candidate], deadline: Date().addingTimeInterval(3))
        XCTAssertEqual(third, [port])
        let cancelledCleanup = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            await engine.stop()
        }
        await cancelledCleanup.value
        XCTAssertEqual(core.counts.0, 2); XCTAssertEqual(core.counts.1, 2, "Cancellation must not suppress native cleanup")
    }
}
