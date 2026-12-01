import XCTest
import Foundation
import Darwin
import Security
@testable import RayCore
@testable import RayFinderIOS

/// One-shot bounded test server; accepts delayed and fragmented HTTP headers.
private final class LocalServer {
    let fd: Int32, port: Int
    private let response: Data
    private let delayBody: Bool
    private let lock = NSLock()
    private var _request = "", _error = ""
    var request: String { lock.lock(); defer { lock.unlock() }; return _request }
    var error: String { lock.lock(); defer { lock.unlock() }; return _error }
    init(response: String, delayBody: Bool = false) throws {
        self.response = Data(response.utf8); self.delayBody = delayBody
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw CoreError.message("socket failed") }
        var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: in_addr_t(INADDR_LOOPBACK).bigEndian); address.sin_port = 0
        let ok = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard ok == 0, listen(fd, 4) == 0 else { close(fd); throw CoreError.message("bind failed") }
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        guard withUnsafeMutablePointer(to: &address, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &size) } }) == 0 else { close(fd); throw CoreError.message("getsockname failed") }
        self.fd = fd; self.port = Int(UInt16(bigEndian: address.sin_port)); _ = fcntl(fd, F_SETFL, O_NONBLOCK)
    }
    func start(done: XCTestExpectation) {
        DispatchQueue.global().async { [self] in
            defer { done.fulfill() }
            let limit = Date().addingTimeInterval(8); var client: Int32 = -1
            while Date() < limit { client = accept(fd, nil, nil); if client >= 0 { break }; usleep(20_000) }
            guard client >= 0 else { record(error: "accept timed out"); return }
            defer { close(client) }
            let flags = fcntl(client, F_GETFL)
            guard flags >= 0, fcntl(client, F_SETFL, flags & ~O_NONBLOCK) == 0 else { record(error: "blocking-mode setup failed"); return }
            var timeout = timeval(tv_sec: 5, tv_usec: 0), noSignal: Int32 = 1
            _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
            var bytes = [UInt8](repeating: 0, count: 8192), received = Data()
            while received.count < 16384 && received.range(of: Data("\r\n\r\n".utf8)) == nil {
                let n = recv(client, &bytes, bytes.count, 0)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { record(error: "read failed: \(errno), \(received.count) bytes"); return }
                received.append(contentsOf: bytes.prefix(n))
            }
            guard received.range(of: Data("\r\n\r\n".utf8)) != nil else { record(error: "headers too large"); return }
            lock.lock(); _request = String(decoding: received, as: UTF8.self); lock.unlock()
            func sendData(_ data: Data) -> Int {
                data.withUnsafeBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return 0 }; var index = 0
                    while index < raw.count {
                        let n = send(client, base.advanced(by: index), raw.count - index, 0)
                        if n < 0 && errno == EINTR { continue }; if n <= 0 { break }; index += n
                    }
                    return index
                }
            }
            var sent = 0
            if delayBody, let boundary = response.range(of: Data("\r\n\r\n".utf8)) {
                sent += sendData(Data(response[..<boundary.upperBound]))
                usleep(150_000) // Ensure the illegal body arrives after the headers.
                sent += sendData(Data(response[boundary.upperBound...]))
            } else {
                sent = sendData(response)
            }
            if sent != response.count { record(error: "short response: \(sent)/\(response.count)") }
        }
    }
    private func record(error: String) { lock.lock(); _error = error; lock.unlock() }
    deinit { close(fd) }
}
// libXray binds asynchronously. Retry the *local inbound* only; this does
// not contact a public proxy or change the quality gates.
private func waitForInbound(_ port: Int) async throws {
    for _ in 0..<30 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw CoreError.message("readiness socket failed") }
        var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET); address.sin_addr = in_addr(s_addr: in_addr_t(INADDR_LOOPBACK).bigEndian)
        address.sin_port = UInt16(port).bigEndian
        let result = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        close(fd)
        if result == 0 { return }
        try await Task.sleep(nanoseconds: 60_000_000)
    }
    throw CoreError.message("Xray local inbound did not start")
}
// Test-only trust delegate. Production verification must use normal system trust.
private final class LocalCertificateTrust: NSObject, URLSessionDelegate {
    let certificate: SecCertificate
    init(certificate: SecCertificate) { self.certificate = certificate }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host == "rayfinder-test.invalid", let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil); return
        }
        let anchors = [certificate] as CFArray
        let setAnchors = SecTrustSetAnchorCertificates(trust, anchors)
        let anchorsOnly = SecTrustSetAnchorCertificatesOnly(trust, true)
        var trustError: CFError?
        let valid = setAnchors == errSecSuccess && anchorsOnly == errSecSuccess && SecTrustEvaluateWithError(trust, &trustError)
        guard valid else {
            NSLog("Test fixture TLS trust rejected: anchors=%d, anchorsOnly=%d, error=%@", setAnchors, anchorsOnly, String(describing: trustError))
            completionHandler(.cancelAuthenticationChallenge, nil); return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
private final class RawEvents {
    private let lock = NSLock()
    private var events: [RawHTTP204.Event] = []
    func record(_ event: RawHTTP204.Event) { lock.lock(); events.append(event); lock.unlock() }
    var recorded: [RawHTTP204.Event] { lock.lock(); defer { lock.unlock() }; return events }
}
final class ProxyTests: XCTestCase {
    func testRaw204DeadlineIncludesWorkerQueueDelay() async throws {
        let queue = DispatchQueue(label: "test.raw204.blocked"), release = DispatchSemaphore(value: 0), started = DispatchSemaphore(value: 0)
        queue.async { started.signal(); release.wait() }
        XCTAssertEqual(started.wait(timeout: .now() + 2), .success)
        defer { release.signal() }
        let start = ProcessInfo.processInfo.systemUptime
        let result = await RawHTTP204.fetch(URL(string: "http://example.com/proof")!, port: 32123, timeout: 0.15, workQueue: queue)
        XCTAssertNil(result)
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 2, "Blocked work queue extended the deadline")
    }
    func testRaw204CancellationIncludesWorkerQueueDelay() async throws {
        let queue = DispatchQueue(label: "test.raw204.cancelled"), release = DispatchSemaphore(value: 0), started = DispatchSemaphore(value: 0)
        queue.async { started.signal(); release.wait() }
        XCTAssertEqual(started.wait(timeout: .now() + 2), .success)
        defer { release.signal() }
        let task = Task { await RawHTTP204.fetch(URL(string: "http://example.com/proof")!, port: 32123, timeout: 5, workQueue: queue) }
        try await Task.sleep(nanoseconds: 50_000_000)
        let start = ProcessInfo.processInfo.systemUptime
        task.cancel()
        let result = await task.value
        XCTAssertNil(result)
        XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 2, "Blocked work queue delayed cancellation")
    }
    func testLivePublicSourceThroughFullScanner() async throws {
        // Live-network integration test, not a deterministic unit test or a
        // benchmark. It uses the real gates and only 50 candidates for CI.
        guard ProcessInfo.processInfo.environment["RAYFINDER_LIVE_IOS_TEST"] == "1" else { throw XCTSkip("Opt-in live public proxy integration") }
        var settings = Settings(); settings.sources = [Defaults.sources[0]]; settings.testCount = 50; settings.maxResults = 10; settings.requireStability = true
        let suite = "app.rayfinder.live-test.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = StateStore(defaults: defaults), initial: AppState = {
            var value = AppState(); value.settings = settings; return value
        }()
        let ledger = ScanLedger(state: initial, store: store)
        try ledger.beginScan()
        let deadline = Date().addingTimeInterval(150)
        let input = try await ScanInputLoader.load(settings: settings, cachedBlocklist: nil, deadline: deadline, progress: ledger)
        if let text = input.refreshedBlocklist, let at = input.refreshedAt { try ledger.refreshedBlocklist(text, at: at) }
        let engine = ManagedXray(core: AppleXray())
        do {
            let report = try await ScanPipeline.run(candidates: input.candidates, settings: settings, blocklist: input.blocklist, seen: [], failed: [:], network: engine, driver: engine, control: ProbeControl(), progress: ledger, deadline: deadline)
            await engine.stop()
            NSLog("Public proxy integration: %@", ledger.snapshot().state.lastReport)
            XCTAssertEqual(report.preparation.shortlisted, 50)
            XCTAssertFalse(report.probe.probedIDs.isEmpty)
            XCTAssertEqual(Set(store.load().state.probedIds), Set(report.probe.probedIDs))
            XCTAssertTrue(report.results.allSatisfy { $0.passed && $0.speedKbps >= Double(settings.minSpeedKbps) && $0.sitesOk.count >= settings.minSitesOk })
            XCTAssertGreaterThan(report.results.count, 0, "No public proxy passed all required gates on this runner; inspect scan diagnostics")
        } catch { await engine.stop(); throw error }
    }
    func testRawHTTPS204RequiresTrustAndRejectsIllegalBodies() async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        var xray = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        xray["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1", "wrong-host.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(xray)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let certURL = try XCTUnwrap(Bundle(for: ProxyTests.self).url(forResource: "test-ca", withExtension: "der"))
        let anchor = try Data(contentsOf: certURL)
        func url(_ path: String, host: String = "rayfinder-test.invalid") -> URL { URL(string: "https://\(host):48771/\(path)")! }
        let events = RawEvents()
        let untrusted = await RawHTTP204.fetch(url("raw204-clean"), port: port, timeout: 8, diagnostic: events.record, useTLS: true)
        XCTAssertNil(untrusted, "Production system trust must reject the fixture CA")
        let wrongHost = await RawHTTP204.fetch(url("raw204-clean", host: "wrong-host.invalid"), port: port, timeout: 8, useTLS: true, testAnchorDER: anchor)
        XCTAssertNil(wrongHost, "Anchor trust must not disable hostname verification")
        let clean = await RawHTTP204.fetch(url("raw204-clean"), port: port, timeout: 8, diagnostic: events.record, useTLS: true, testAnchorDER: anchor)
        XCTAssertEqual(clean?.status, 204, "Raw TLS clean response failed: \(events.recorded)")
        XCTAssertEqual(clean?.body, Data())
        let framed = await RawHTTP204.fetch(url("raw204-frame"), port: port, timeout: 8, useTLS: true, testAnchorDER: anchor)
        XCTAssertNil(framed, "Illegal content-length framing must be rejected")
        let body = await RawHTTP204.fetch(url("raw204-body"), port: port, timeout: 8, useTLS: true, testAnchorDER: anchor)
        XCTAssertNil(body, "A delayed illegal body must be detected")
    }
    func testProductionHTTPS204UsesSystemTrustThroughActualXray() async throws {
        guard ProcessInfo.processInfo.environment["RAYFINDER_LIVE_HTTPS204_TEST"] == "1" else { throw XCTSkip("Opt-in public HTTPS 204 compatibility test") }
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        let xray = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom"]], ports: [port])
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(xray)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let events = RawEvents()
        let traffic = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(12), rawDiagnostic: events.record)
        let response = await traffic.fetch(Verification.httpsRecheck, limit: 1, timeout: 10)
        XCTAssertEqual(response?.status, 204, "Production TLS 204 failed: \(events.recorded)")
        XCTAssertEqual(response?.body, Data())
        XCTAssertTrue(events.recorded.contains(.accepted))
    }
    func testManagedBatchDriverUsesActualAppleCore() async throws {
        let done = expectation(description: "managed core reached origin")
        let body = "MANAGED_APPLE_CORE_OK"
        let origin = try LocalServer(response: "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)")
        origin.start(done: done)
        let config = try XCTUnwrap(Parser.parse("vless://id@example.com:443?security=tls"))
        // Test-only freedom outbound: proves driver/core routing, not public proxy protocols.
        let candidate = PinnedCandidate(original: config, address: "8.8.8.8", outbound: ["protocol":"freedom"])
        let engine = ManagedXray(core: AppleXray())
        let ports = try await engine.start([candidate], deadline: Date().addingTimeInterval(10))
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { await engine.stop(); XCTFail("socket failed"); return }
        var addr = sockaddr_in(); addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET); addr.sin_port = UInt16(ports[0]).bigEndian
        addr.sin_addr = in_addr(s_addr: in_addr_t(INADDR_LOOPBACK).bigEndian)
        let connected = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        XCTAssertEqual(connected, 0)
        var timeout = timeval(tv_sec: 8, tv_usec: 0), noSignal: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        let request = "GET http://127.0.0.1:\(origin.port)/managed HTTP/1.1\r\nHost: 127.0.0.1:\(origin.port)\r\nConnection: close\r\n\r\n"
        XCTAssertEqual(request.withCString { send(fd, $0, strlen($0), 0) }, request.utf8.count)
        var bytes = [UInt8](repeating: 0, count: 1024), received = Data()
        while true { let n = recv(fd, &bytes, bytes.count, 0); if n <= 0 { break }; received.append(contentsOf: bytes.prefix(n)) }
        close(fd)
        await fulfillment(of: [done], timeout: 10)
        XCTAssertTrue(String(decoding: received, as: UTF8.self).contains(body))
        XCTAssertTrue(origin.request.contains("/managed"), "Origin did not receive traffic: \(origin.error)")
        await engine.stop()
    }
    func testURLSessionThroughActualXrayToLocalOrigin() async throws {
        let core = AppleXray(); XCTAssertFalse(try CoreAPI.version(core).isEmpty)
        let body = "RAYFINDER_REAL_ORIGIN", done = expectation(description: "origin reached")
        let server = try LocalServer(response: "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)")
        server.start(done: done)
        let port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        // .invalid cannot resolve directly. Only Xray's local DNS mapping can reach origin.
        var config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        config["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(config)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let options = URLSessionConfiguration.ephemeral; options.timeoutIntervalForRequest = 8
        options.connectionProxyDictionary = ["HTTPEnable":1, "HTTPProxy":"127.0.0.1", "HTTPPort":port]
        let session = URLSession(configuration: options); defer { session.invalidateAndCancel() }
        let (data, response) = try await session.data(from: XCTUnwrap(URL(string: "http://rayfinder-test.invalid:\(server.port)/proof")))
        await fulfillment(of: [done], timeout: 10)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(String(decoding: data, as: UTF8.self), body)
        XCTAssertTrue(server.request.contains("/proof"), "Origin did not receive request: \(server.error)")
    }
    func testActualHTTPSViaXrayToControlledTLSOrigin() async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        var xray = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        xray["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(xray)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let certURL = try XCTUnwrap(Bundle(for: ProxyTests.self).url(forResource: "test-ca", withExtension: "der"))
        let certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, Data(contentsOf: certURL) as CFData))
        let trust = LocalCertificateTrust(certificate: certificate)
        let options = URLSessionConfiguration.ephemeral; options.timeoutIntervalForRequest = 8
        options.connectionProxyDictionary = ["HTTPSEnable": 1, "HTTPSProxy":"127.0.0.1", "HTTPSPort":port]
        let session = URLSession(configuration: options, delegate: trust, delegateQueue: nil); defer { session.invalidateAndCancel() }
        // This .invalid host can reach the origin only via Xray's DNS override. The
        // test trusts only the embedded local test CA certificate and still verifies the host.
        let url = try XCTUnwrap(URL(string: "https://rayfinder-test.invalid:48771/secure-proof"))
        // Without the fixture anchor the same self-signed TLS server must fail.
        // Successful anchored access below distinguishes certificate failure from
        // a broken proxy and ensures the test doesn't disable trust globally.
        let systemTrust = URLSession(configuration: options); defer { systemTrust.invalidateAndCancel() }
        do { _ = try await systemTrust.data(from: url); XCTFail("Untrusted test certificate was accepted") }
        catch {
            let code = (error as NSError).code
            XCTAssertTrue([NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasUnknownRoot].contains(code), "Expected an untrusted-certificate failure, not: \(error)")
        }
        let (data, response) = try await session.data(from: url)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "RAYFINDER_LOCAL_TLS_OK")
    }
    func testProductionTrafficClientUsesXrayAndBoundsResponse() async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        let done = expectation(description: "production traffic client reached origin")
        let body = "abcdefghijklmnopqrst"
        let origin = try LocalServer(response: "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)")
        origin.start(done: done)
        var config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        config["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(config)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let client = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(10))
        let response = await client.fetch("http://rayfinder-test.invalid:\(origin.port)/bounded", limit: 10, timeout: 8)
        let result = try XCTUnwrap(response)
        await fulfillment(of: [done], timeout: 10)
        XCTAssertEqual(result.status, 200); XCTAssertEqual(String(decoding: result.body, as: UTF8.self), "abcdefghij")
        XCTAssertGreaterThanOrEqual(result.bodySeconds, 0)
        XCTAssertTrue(origin.request.contains("/bounded"), "Origin did not receive traffic: \(origin.error)")
    }
    func testProductionTrafficRejectsFramed204Body() async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        let done = expectation(description: "malformed 204 sent")
        let origin = try LocalServer(response: "HTTP/1.1 204 No Content\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
        origin.start(done: done)
        var config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        config["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(config)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let events = RawEvents()
        let client = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(10), rawDiagnostic: events.record)
        let response = await client.fetch("http://rayfinder-test.invalid:\(origin.port)/malformed", limit: 1, timeout: 8)
        await fulfillment(of: [done], timeout: 10)
        XCTAssertTrue(origin.request.contains("/malformed"), "Origin did not receive malformed request: \(origin.error)")
        XCTAssertEqual(origin.error, "", "Origin did not send the malformed response")
        XCTAssertNil(response, "A 204 explicitly carrying a body must never pass")
        XCTAssertEqual(events.recorded, [.illegalFraming], "Rejection must be caused by inspecting the framing, not by a transport failure")
    }
    private func checkRaw204(_ responseText: String, shouldPass: Bool, delayBody: Bool = false) async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        let done = expectation(description: "raw 204 origin reached")
        let origin = try LocalServer(response: responseText, delayBody: delayBody); origin.start(done: done)
        var config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        config["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(config)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let events = RawEvents()
        let client = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(10), rawDiagnostic: events.record)
        let response = await client.fetch("http://rayfinder-test.invalid:\(origin.port)/proof204", limit: 1, timeout: 8)
        await fulfillment(of: [done], timeout: 10)
        XCTAssertTrue(origin.request.contains("/proof204"), "Origin did not receive raw request: \(origin.error)")
        XCTAssertEqual(origin.error, "", "Origin did not send the raw response")
        if shouldPass { XCTAssertEqual(response?.status, 204); XCTAssertTrue(response?.body.isEmpty == true) }
        else { XCTAssertNil(response) }
        XCTAssertEqual(events.recorded, [shouldPass ? .accepted : .unexpectedBody], "A transport failure is not evidence of response validation")
    }
    func testProductionTrafficAcceptsClean204() async throws {
        try await checkRaw204("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", shouldPass: true)
    }
    func testProductionTrafficRejectsUnframed204Body() async throws {
        try await checkRaw204("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\nx", shouldPass: false, delayBody: true)
    }
    func testProductionTrafficRejectsUntrustedTLS() async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        var config = try CoreAPI.proxyConfig(outbounds: [["protocol":"freedom", "settings":["domainStrategy":"UseIP"]]], ports: [port])
        config["dns"] = ["hosts":["rayfinder-test.invalid":"127.0.0.1"]]
        _ = try CoreAPI.call(core, method: "runXray", payload: ["xrayJson": try Canonical.stringify(config)])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let client = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(15))
        let response = await client.fetch("https://rayfinder-test.invalid:48771/secure-proof", limit: 100, timeout: 8)
        XCTAssertNil(response, "Production client must not trust the test CA")
    }
    func testProductionHTTPSDownloadsSpeedSampleViaXray() async throws {
        let core = AppleXray(), port = try XCTUnwrap(CoreAPI.freePorts(core, count: 1).first)
        try CoreAPI.start(core, outbounds: [["protocol":"freedom"]], ports: [port])
        defer { try? CoreAPI.stop(core) }
        try await waitForInbound(port)
        let client = LocalProxyTraffic(port: port, deadline: Date().addingTimeInterval(10))
        // Actual reference speed endpoint and timeout, with normal system TLS trust.
        let response = await client.fetch(Verification.speedURL, limit: 100000, timeout: 8)
        XCTAssertEqual(response?.status, 200, "Could not get a real system-trusted HTTPS response through Xray")
        XCTAssertGreaterThanOrEqual(response?.body.count ?? 0, 30000, "No usable speed sample")
        XCTAssertTrue((response?.bodySeconds ?? 0) > 0)
    }
    func testProductionHTTPSUsesConfiguredProxy() async throws {
        let done = expectation(description: "production client issued CONNECT")
        let proxy = try LocalServer(response: "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        proxy.start(done: done)
        let client = LocalProxyTraffic(port: proxy.port, deadline: Date().addingTimeInterval(10))
        let result = await client.fetch("https://example.com/proxy-proof", limit: 100, timeout: 8)
        await fulfillment(of: [done], timeout: 10)
        XCTAssertNil(result)
        XCTAssertTrue(proxy.request.hasPrefix("CONNECT example.com:443"), "Production HTTPS bypassed proxy or did not reach it: \(proxy.error); \(proxy.request)")
        XCTAssertEqual(proxy.error, "")
    }
    func testHTTPSIssuesCONNECTToConfiguredProxy() async throws {
        let done = expectation(description: "proxy received CONNECT")
        let proxy = try LocalServer(response: "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        proxy.start(done: done)
        let options = URLSessionConfiguration.ephemeral; options.timeoutIntervalForRequest = 5
        options.connectionProxyDictionary = ["HTTPSEnable":1, "HTTPSProxy":"127.0.0.1", "HTTPSPort":proxy.port]
        let session = URLSession(configuration: options); defer { session.invalidateAndCancel() }
        _ = try? await session.data(from: XCTUnwrap(URL(string: "https://rayfinder-test.invalid/proof")))
        await fulfillment(of: [done], timeout: 10)
        XCTAssertTrue(proxy.request.hasPrefix("CONNECT rayfinder-test.invalid:443"), "CONNECT did not reach proxy: \(proxy.error); \(proxy.request)")
    }
}
