import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// An HTTP CONNECT tunnel preserves the target's raw bytes. An ordinary HTTP
/// proxy request through libXray rewrites a 204 and strips illegal framing/body.
/// Require close-delimited EOF, so delayed bytes cannot look like an empty body.
/// This intentionally fails closed on timeouts, redirects, or ambiguous framing.
internal enum RawHTTP204 {
    // Internal evidence used by tests and eventual per-gate diagnostics. A nil
    // result alone cannot distinguish a deliberate rejection from a broken tunnel.
    enum Event: Equatable { case accepted, illegalFraming, unexpectedBody, transportOrProtocolFailure(String) }
    private final class Cancellation: @unchecked Sendable {
        private let lock = NSLock(); private var value = false
        func cancel() { lock.lock(); value = true; lock.unlock() }
        var cancelled: Bool { lock.lock(); defer { lock.unlock() }; return value }
    }
    private static let timerQueue = DispatchQueue(label: "app.rayfinder.raw204.deadlines", qos: .userInitiated)
    private final class Pending: @unchecked Sendable {
        private let lock = NSLock(), flag: Cancellation, end: TimeInterval
        private var completed = false, continuation: CheckedContinuation<TrafficResponse?, Never>?
        private var timer: DispatchSourceTimer?
        init(flag: Cancellation, end: TimeInterval) { self.flag = flag; self.end = end }
        func start(_ continuation: CheckedContinuation<TrafficResponse?, Never>, deadline: DispatchTime) {
            lock.lock()
            if completed { lock.unlock(); continuation.resume(returning: nil); return }
            self.continuation = continuation
            let timer = DispatchSource.makeTimerSource(queue: RawHTTP204.timerQueue)
            self.timer = timer
            timer.schedule(deadline: deadline)
            timer.setEventHandler { [weak self] in self?.finish(nil) }
            timer.resume()
            lock.unlock()
        }
        func finish(_ response: TrafficResponse?) {
            lock.lock()
            guard !completed else { lock.unlock(); return }
            completed = true
            let continuation = self.continuation; self.continuation = nil
            let timer = self.timer; self.timer = nil
            let inTime = ProcessInfo.processInfo.systemUptime < end
            lock.unlock()
            flag.cancel(); timer?.cancel()
            continuation?.resume(returning: inTime ? response : nil)
        }
    }
    static func fetch(_ url: URL, port: Int, timeout: TimeInterval, diagnostic: ((Event) -> Void)? = nil,
                      workQueue: DispatchQueue = .global(qos: .utility), useTLS: Bool = false,
                      testAnchorDER: Data? = nil) async -> TrafficResponse? {
        guard timeout.isFinite, timeout > 0, timeout < 31_536_000 else { return nil }
        // Start the budget before dispatching: a starved queue must not extend it.
        let end = ProcessInfo.processInfo.systemUptime + timeout
        let deadline = DispatchTime.now() + timeout
        let flag = Cancellation(), pending = Pending(flag: flag, end: end)
        return await withTaskCancellationHandler(operation: {
            await withCheckedContinuation { continuation in
                pending.start(continuation, deadline: deadline)
                workQueue.async {
                    let response = run(url, proxyPort: port, end: end, flag: flag, diagnostic: diagnostic, useTLS: useTLS, testAnchorDER: testAnchorDER)
                    pending.finish(response)
                }
            }
        }, onCancel: { pending.finish(nil) })
    }
    private static func run(_ url: URL, proxyPort: Int, end: TimeInterval, flag: Cancellation, diagnostic: ((Event) -> Void)?, useTLS: Bool, testAnchorDER: Data?) -> TrafficResponse? {
        var event: Event = .transportOrProtocolFailure("worker-start-or-input")
        defer { diagnostic?(event) }
        guard !flag.cancelled, ProcessInfo.processInfo.systemUptime < end else { return nil }
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false), let suppliedHost = components.host, !suppliedHost.isEmpty else { return nil }
        let host = suppliedHost.hasPrefix("[") && suppliedHost.hasSuffix("]") ? String(suppliedHost.dropFirst().dropLast()) : suppliedHost
        let targetPort = components.port ?? (useTLS ? 443 : 80)
        guard !host.isEmpty, host.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45,46,58].contains($0) }),
              (1...65535).contains(targetPort) else { return nil }
        let formattedHost = host.contains(":") ? "[\(host)]" : host
        let authority = "\(formattedHost):\(targetPort)"
        let path = (components.percentEncodedPath.isEmpty ? "/" : components.percentEncodedPath) + (components.percentEncodedQuery.map { "?" + $0 } ?? "")
        guard path.utf8.count <= 8192, path.utf8.allSatisfy({ (33...126).contains($0) }) else { return nil }
        #if canImport(Darwin)
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        #else
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #endif
        guard fd >= 0 else { return nil }; defer { close(fd) }
        #if canImport(Darwin)
        var noSignal: Int32 = 1; _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        #endif
        let flags = fcntl(fd, F_GETFL, 0)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return nil }
        func ready(_ events: Int16) -> Bool {
            while !flag.cancelled {
                let left = end - ProcessInfo.processInfo.systemUptime
                if left <= 0 { return false }
                var p = pollfd(fd: fd, events: events, revents: 0)
                let n = poll(&p, 1, Int32(min(100, max(1, left * 1000))))
                if n > 0 { return !flag.cancelled && ProcessInfo.processInfo.systemUptime < end && p.revents & Int16(POLLNVAL) == 0 }
                if n < 0 && errno != EINTR { return false }
            }
            return false
        }
        var address = sockaddr_in()
        #if canImport(Darwin)
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        #endif
        address.sin_family = sa_family_t(AF_INET); address.sin_port = UInt16(proxyPort).bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        event = .transportOrProtocolFailure("connect-inbound")
        let result = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if result != 0 {
            guard errno == EINPROGRESS, ready(Int16(POLLOUT)) else { return nil }
            var failure: Int32 = 0, length = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &failure, &length) == 0, failure == 0 else { return nil }
        }
        func sendAll(_ string: String) -> Bool {
            let bytes = Array(string.utf8); var cursor = 0
            while cursor < bytes.count {
                guard ready(Int16(POLLOUT)) else { return false }
                let n = bytes.withUnsafeBytes { buf -> Int in
                    #if canImport(Darwin)
                    return send(fd, buf.baseAddress!.advanced(by: cursor), bytes.count - cursor, 0)
                    #else
                    return send(fd, buf.baseAddress!.advanced(by: cursor), bytes.count - cursor, Int32(MSG_NOSIGNAL))
                    #endif
                }
                if n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
                guard n > 0 else { return false }; cursor += n
            }
            return true
        }
        func receive() -> Data? {
            var buffer = [UInt8](repeating: 0, count: 4096)
            while ready(Int16(POLLIN)) {
                let n = recv(fd, &buffer, buffer.count, 0)
                if n == 0 { return Data() }
                if n > 0 { return Data(buffer.prefix(n)) }
                if errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK { return nil }
            }
            return nil
        }
        event = .transportOrProtocolFailure("send-CONNECT")
        guard sendAll("CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n\r\n") else { return nil }
        event = .transportOrProtocolFailure("read-CONNECT-response")
        let separator = Data("\r\n\r\n".utf8); var reply = Data()
        while reply.range(of: separator) == nil {
            guard reply.count < 16384, let chunk = receive(), !chunk.isEmpty else { return nil }; reply.append(chunk)
        }
        event = .transportOrProtocolFailure("parse-CONNECT-response")
        guard let split = reply.range(of: separator), split.upperBound == reply.endIndex,
              let header = String(data: reply[..<split.lowerBound], encoding: .isoLatin1),
              let first = header.components(separatedBy: "\r\n").first,
              first.hasPrefix("HTTP/1.1 200 ") || first.hasPrefix("HTTP/1.0 200 ") else { return nil }
        // The TLS path is currently exercised only by internal tests. The
        // public client remains fail-closed until system trust and byte-level
        // body detection are validated on iOS.
        #if canImport(Darwin) && canImport(Security)
        var tls: RawTLSChannel?
        if useTLS {
            event = .transportOrProtocolFailure("TLS-handshake-or-trust")
            guard let channel = RawTLSChannel.open(fd: fd, hostname: host, ready: ready, testAnchorDER: testAnchorDER) else { return nil }
            tls = channel
        }
        func sendTarget(_ data: String) -> Bool { tls?.write(data) ?? sendAll(data) }
        func receiveTarget() -> Data? { if let tls { return tls.read() }; return receive() }
        #else
        guard !useTLS else { return nil }
        func sendTarget(_ data: String) -> Bool { sendAll(data) }
        func receiveTarget() -> Data? { receive() }
        #endif
        let start = ProcessInfo.processInfo.systemUptime
        event = .transportOrProtocolFailure("send-target-request")
        guard sendTarget("GET \(path) HTTP/1.1\r\nHost: \(authority)\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124 Mobile Safari/537.36\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n") else { return nil }
        reply.removeAll(keepingCapacity: true)
        event = .transportOrProtocolFailure("read-target-headers")
        while reply.range(of: separator) == nil {
            guard reply.count < 16384, let chunk = receiveTarget(), !chunk.isEmpty else { return nil }; reply.append(chunk)
        }
        event = .transportOrProtocolFailure("parse-target-headers")
        guard let endHeader = reply.range(of: separator),
              let responseHeader = String(data: reply[..<endHeader.lowerBound], encoding: .isoLatin1) else { return nil }
        let lines = responseHeader.components(separatedBy: "\r\n")
        guard let status = lines.first, status.hasPrefix("HTTP/1.1 204 ") || status.hasPrefix("HTTP/1.0 204 ") else { return nil }
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = line[..<colon].lowercased(), value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if name == "transfer-encoding" { event = .illegalFraming; return nil }
            if name == "content-length", value != "0" { event = .illegalFraming; return nil }
        }
        if endHeader.upperBound != reply.endIndex { event = .unexpectedBody; return nil }
        // Require EOF, not merely the absence of bytes in the first packet.
        event = .transportOrProtocolFailure("read-target-EOF")
        guard let tail = receiveTarget(), !flag.cancelled else { return nil }
        if !tail.isEmpty { event = .unexpectedBody; return nil }
        event = .accepted
        return TrafficResponse(status: 204, body: Data(), bodySeconds: max(0, ProcessInfo.processInfo.systemUptime - start))
    }
}
