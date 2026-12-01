#if os(Linux)
import XCTest
import Foundation
import Glibc
@testable import RayCore
private final class SharedCore: CoreInvoker {
    let handle: UnsafeMutableRawPointer
    let call: @convention(c) (UnsafeMutablePointer<CChar>?) -> UnsafeMutablePointer<CChar>?
    let release: @convention(c) (UnsafeMutablePointer<CChar>?) -> Void
    init(_ path: String) throws {
        guard let h = dlopen(path, RTLD_NOW | RTLD_LOCAL), let a = dlsym(h, "CGoInvoke"), let b = dlsym(h, "CGoFree") else { throw CoreError.message("Could not load libXray symbols") }
        handle = h; call = unsafeBitCast(a, to: (@convention(c) (UnsafeMutablePointer<CChar>?) -> UnsafeMutablePointer<CChar>?).self)
        release = unsafeBitCast(b, to: (@convention(c) (UnsafeMutablePointer<CChar>?) -> Void).self)
    }
    func invoke(_ requestJSON: String) throws -> String {
        var request = Array(requestJSON.utf8CString)
        guard let response = call(&request) else { throw CoreError.message("Empty core response") }
        defer { release(response) }
        return String(cString: response)
    }
}
private final class LiveProgress: ScanProgress {
    private let lock = NSLock()
    func status(_ message: String, done: Int, total: Int) {}
    func log(_ message: String) { lock.lock(); print("LIVE:", message); lock.unlock() }
    func summary(_ text: String) { lock.lock(); print("LIVE SUMMARY:", text); lock.unlock() }
    func probed(_ ids: [String]) throws {}
    func verified(_ records: [VerificationRecord]) throws {}
}
final class RealCoreTests: XCTestCase {
    func testCoreRoutesToControlledLoopbackOrigin() throws {
        guard let path = ProcessInfo.processInfo.environment["RAYFINDER_LIBXRAY_PATH"] else { throw XCTSkip("Real Linux libXray not configured") }
        let core = try SharedCore(path); XCTAssertFalse(try CoreAPI.version(core).isEmpty)
        let server = Process(); server.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        server.arguments = ["-u", "-c", """
from http.server import HTTPServer, BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(204); self.send_header('Content-Length','0'); self.end_headers()
 def log_message(self,*args): pass
s=HTTPServer(('127.0.0.1',0),H); print(s.server_port,flush=True); s.handle_request()
"""]
        let pipe = Pipe(); server.standardOutput = pipe; try server.run(); defer { if server.isRunning { server.terminate() } }
        var line = Data()
        while line.count < 16 { let byte = pipe.fileHandleForReading.readData(ofLength: 1); if byte.isEmpty || byte == Data([10]) { break }; line.append(byte) }
        let origin = try XCTUnwrap(Int(String(decoding: line, as: UTF8.self)))
        let port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        try CoreAPI.start(core, outbounds: [["protocol":"freedom"]], ports: [port]); defer { try? CoreAPI.stop(core) }
        let deadline = Date().addingTimeInterval(5); var client: Int32 = -1
        while Date() < deadline {
            let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
            var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_port = UInt16(port).bigEndian; addr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
            let connected = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            if connected == 0 { client = fd; break }; close(fd); usleep(100000)
        }
        XCTAssertGreaterThanOrEqual(client, 0); guard client >= 0 else { return }; defer { close(client) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0); _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let request = "GET http://127.0.0.1:\(origin)/proof HTTP/1.1\r\nHost: 127.0.0.1:\(origin)\r\nConnection: close\r\n\r\n"
        XCTAssertEqual(request.withCString { send(client, $0, strlen($0), 0) }, request.utf8.count)
        var data = Data(), buf = [UInt8](repeating: 0, count: 1024)
        while true { let n = recv(client, &buf, buf.count, 0); if n <= 0 { break }; data.append(contentsOf: buf.prefix(n)); if data.count > 4096 { break } }
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.contains(" 204 "), text); XCTAssertEqual(text.components(separatedBy: "\r\n\r\n").dropFirst().joined(), "")
    }
    func testRaw204ThroughActualXrayRejectsFramedAndDelayedBodies() async throws {
        guard let path = ProcessInfo.processInfo.environment["RAYFINDER_LIBXRAY_PATH"] else { throw XCTSkip("Real Linux libXray not configured") }
        let core = try SharedCore(path)
        let server = Process(); server.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        server.arguments = ["-u", "-c", """
import socket, time
s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(5); print(s.getsockname()[1],flush=True)
for _ in range(3):
 c,_=s.accept(); data=b''
 while b'\\r\\n\\r\\n' not in data: data += c.recv(4096)
 if b'/good ' in data: response=b'HTTP/1.1 204 No Content\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n'; c.sendall(response)
 elif b'/framed ' in data: c.sendall(b'HTTP/1.1 204 No Content\\r\\nContent-Length: 1\\r\\nConnection: close\\r\\n\\r\\nx')
 else:
  c.sendall(b'HTTP/1.1 204 No Content\\r\\nConnection: close\\r\\n\\r\\n'); time.sleep(0.1); c.sendall(b'x')
 c.close()
s.close()
"""]
        let pipe = Pipe(); server.standardOutput = pipe; try server.run(); defer { if server.isRunning { server.terminate() } }
        var line = Data()
        while line.count < 16 { let byte = pipe.fileHandleForReading.readData(ofLength: 1); if byte.isEmpty || byte == Data([10]) { break }; line.append(byte) }
        let origin = try XCTUnwrap(Int(String(decoding: line, as: UTF8.self)))
        let port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        var config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        config["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(config)])
        defer { try? CoreAPI.stop(core) }
        // The callback runs before each async fetch resumes; each result must
        // identify an actual framing/body rejection, not a network failure.
        final class Events: @unchecked Sendable {
            let lock = NSLock(); var storage: [RawHTTP204.Event] = []
            func add(_ e: RawHTTP204.Event) { lock.lock(); storage.append(e); lock.unlock() }
            var values: [RawHTTP204.Event] { lock.lock(); defer { lock.unlock() }; return storage }
        }
        let events = Events()
        let client = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(15), rawDiagnostic: events.add)
        let base = "http://rayfinder-test.invalid:\(origin)"
        let good = await client.fetch(base + "/good", limit: 1, timeout: 4)
        XCTAssertEqual(good?.status, 204); XCTAssertTrue(good?.body.isEmpty == true)
        let framed = await client.fetch(base + "/framed", limit: 1, timeout: 4); XCTAssertNil(framed)
        let unframed = await client.fetch(base + "/unframed", limit: 1, timeout: 4); XCTAssertNil(unframed)
        XCTAssertEqual(events.values, [.accepted, .illegalFraming, .unexpectedBody])
    }

    func testManagedBatchDriverRoutesThroughRealCore() async throws {
        guard let path = ProcessInfo.processInfo.environment["RAYFINDER_LIBXRAY_PATH"] else { throw XCTSkip("Real Linux libXray not configured") }
        let core = try SharedCore(path), engine = ManagedXray(core: core)
        let server = Process(); server.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        server.arguments = ["-u", "-c", """
from http.server import HTTPServer, BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
 def do_GET(self):
  body=b'MANAGED_CORE_OK'; self.send_response(200); self.send_header('Content-Length',str(len(body))); self.send_header('Connection','close'); self.end_headers(); self.wfile.write(body)
 def log_message(self,*a): pass
s=HTTPServer(('127.0.0.1',0),H); print(s.server_port,flush=True); s.handle_request()
"""]
        let output = Pipe(); server.standardOutput = output; try server.run(); defer { if server.isRunning { server.terminate() } }
        var line = Data()
        while line.count < 16 { let b = output.fileHandleForReading.readData(ofLength: 1); if b.isEmpty || b == Data([10]) { break }; line.append(b) }
        let origin = try XCTUnwrap(Int(String(decoding: line, as: UTF8.self)))
        let config = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        // Freedom is a test-only stand-in; this checks the real driver and core,
        // not a public VMess/VLESS/Trojan/Shadowsocks server.
        let candidate = PinnedCandidate(original: config, address: "8.8.8.8", outbound: ["protocol":"freedom"])
        let ports = try await engine.start([candidate], deadline: Date().addingTimeInterval(8))
        do {
            let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0); XCTAssertGreaterThanOrEqual(fd, 0)
            guard fd >= 0 else { throw CoreError.message("socket failed") }; defer { close(fd) }
            var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET); addr.sin_port = UInt16(ports[0]).bigEndian; addr.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
            let connected = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            XCTAssertEqual(connected, 0)
            var timeout = timeval(tv_sec: 5, tv_usec: 0); _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            let request = "GET http://127.0.0.1:\(origin)/proof HTTP/1.1\r\nHost: 127.0.0.1:\(origin)\r\nConnection: close\r\n\r\n"
            XCTAssertEqual(request.withCString { send(fd, $0, strlen($0), Int32(MSG_NOSIGNAL)) }, request.utf8.count)
            var bytes = [UInt8](repeating: 0, count: 1024), received = Data()
            while true { let n = recv(fd, &bytes, bytes.count, 0); if n <= 0 { break }; received.append(contentsOf: bytes.prefix(n)) }
            XCTAssertTrue(String(decoding: received, as: UTF8.self).contains("MANAGED_CORE_OK"))
        } catch { await engine.stop(); throw error }
        await engine.stop()
    }

    func testParsedVLESSOverRealCoreToSeparateLocalVLESSServer() async throws {
        guard let path = ProcessInfo.processInfo.environment["RAYFINDER_LIBXRAY_PATH"] else { throw XCTSkip("Real Linux libXray not configured") }
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let ready = FileManager.default.temporaryDirectory.appendingPathComponent("rayfinder-vless-\(UUID().uuidString)")
        let server = Process(); server.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        server.arguments = [root.appendingPathComponent("TestSupport/vless-origin.py").path, path, ready.path]
        server.standardOutput = FileHandle.nullDevice; server.standardError = FileHandle.nullDevice
        try server.run(); defer { if server.isRunning { _ = kill(server.processIdentifier, SIGKILL); server.waitUntilExit() }; try? FileManager.default.removeItem(at: ready) }
        let start = Date().addingTimeInterval(10)
        while !FileManager.default.fileExists(atPath: ready.path), server.isRunning, Date() < start { try await Task.sleep(nanoseconds: 20_000_000) }
        let text = try String(contentsOf: ready, encoding: .utf8)
        let numbers = text.split(separator: " ").compactMap { Int($0) }
        XCTAssertEqual(numbers.count, 2); guard numbers.count == 2 else { return }
        let source = "vless://19ecb104-4cd6-4df9-ac4c-48839bda7aa6@127.0.0.1:\(numbers[0])?encryption=none"
        var settings = Settings(); settings.blockPrivate = false; settings.useBlocklist = false; settings.allowUnencrypted = true
        let config = try XCTUnwrap(Parser.parse(source, settings: settings))
        let candidate = try EndpointSafety.pin(config, addresses: ["127.0.0.1"], settings: settings, blocklist: nil)
        let engine = ManagedXray(core: try SharedCore(path))
        let ports = try await engine.start([candidate], deadline: Date().addingTimeInterval(8))
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        guard fd >= 0 else { await engine.stop(); throw CoreError.message("fixture socket failed") }
        var address = sockaddr_in(); address.sin_family = sa_family_t(AF_INET); address.sin_port = UInt16(ports[0]).bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        let connected = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        XCTAssertEqual(connected, 0)
        var timeout = timeval(tv_sec: 5, tv_usec: 0); _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let request = "GET http://127.0.0.1:\(numbers[1])/proof HTTP/1.1\r\nHost: 127.0.0.1:\(numbers[1])\r\nConnection: close\r\n\r\n"
        XCTAssertEqual(request.withCString { send(fd, $0, strlen($0), Int32(MSG_NOSIGNAL)) }, request.utf8.count)
        var bytes = [UInt8](repeating: 0, count: 1024), response = Data()
        while true { let n = recv(fd, &bytes, bytes.count, 0); if n <= 0 { break }; response.append(contentsOf: bytes.prefix(n)) }
        close(fd); await engine.stop()
        XCTAssertTrue(String(decoding: response, as: UTF8.self).contains("VLESS_LOOPBACK_PROOF"))
    }

    func testOptInPublicProxySmoke() async throws {
        guard ProcessInfo.processInfo.environment["RAYFINDER_LIVE_TEST"] == "1",
              let path = ProcessInfo.processInfo.environment["RAYFINDER_LIBXRAY_PATH"],
              let sourcePath = ProcessInfo.processInfo.environment["RAYFINDER_LIVE_SOURCE"],
              let blockPath = ProcessInfo.processInfo.environment["RAYFINDER_LIVE_BLOCKLIST"] else {
            throw XCTSkip("Explicit live-network opt-in and fixture paths required")
        }
        let text = try String(contentsOfFile: sourcePath, encoding: .utf8)
        let block = Blocklist(try String(contentsOfFile: blockPath, encoding: .utf8))
        XCTAssertGreaterThan(block.count, 0)
        let links = SourceText.extract(text).map { Candidate(link: $0, source: "live source") }
        var settings = Settings(); settings.testCount = 50; settings.maxResults = 10
        let engine = ManagedXray(core: try SharedCore(path)), progress = LiveProgress()
        do {
            let result = try await ScanPipeline.run(candidates: links, settings: settings, blocklist: block, seen: [], failed: [:], network: engine, driver: engine, control: ProbeControl(), progress: progress, deadline: Date().addingTimeInterval(120))
            XCTAssertLessThanOrEqual(result.probe.probedIDs.count, 50)
            XCTAssertTrue(result.results.allSatisfy { $0.passed })
            await engine.stop()
        } catch { await engine.stop(); throw error }
    }

}
#endif
