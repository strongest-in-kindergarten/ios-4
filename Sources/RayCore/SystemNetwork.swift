import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Isolates blocking POSIX calls behind a concurrency cap. A timed-out resolver
/// may continue inside getaddrinfo, but holds one bounded worker, never blocks the
/// caller, and its late result is discarded. It cannot initiate a proxy dial.
internal final class BoundedWork: @unchecked Sendable {
    final class Cancellation: @unchecked Sendable {
        private let lock = NSLock(); private var stopped = false
        func cancel() { lock.lock(); stopped = true; lock.unlock() }
        var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return stopped }
    }
    private final class Pending<T>: @unchecked Sendable {
        let lock = NSLock(), deadline: Date, cancellation = Cancellation()
        var finished = false, continuation: CheckedContinuation<T?, Never>?, timer: DispatchSourceTimer?
        init(deadline: Date) { self.deadline = deadline }
        func start(_ c: CheckedContinuation<T?, Never>) {
            lock.lock()
            if finished { lock.unlock(); c.resume(returning: nil); return }
            continuation = c
            let timer = DispatchSource.makeTimerSource(queue: BoundedWork.timerQueue)
            self.timer = timer
            timer.schedule(deadline: .now() + max(0, deadline.timeIntervalSinceNow))
            timer.setEventHandler { [weak self] in self?.finish(nil) }
            timer.resume(); lock.unlock()
        }
        @discardableResult func finish(_ value: T?) -> Bool {
            lock.lock()
            guard !finished else { lock.unlock(); return false }
            finished = true; let c = continuation, timer = self.timer
            continuation = nil; self.timer = nil
            let inTime = Date() < deadline
            lock.unlock()
            cancellation.cancel(); timer?.cancel(); c?.resume(returning: inTime ? value : nil)
            return inTime
        }
    }
    private static let timerQueue = DispatchQueue(label: "app.rayfinder.network.deadlines", qos: .userInitiated)
    private let workers: OperationQueue
    init(name: String, limit: Int) {
        workers = OperationQueue(); workers.name = name; workers.maxConcurrentOperationCount = limit
        workers.qualityOfService = .userInitiated
    }
    func run<T>(deadline: Date, onDiscard: @escaping (T) -> Void = { _ in }, job: @escaping (Cancellation) -> T?) async -> T? {
        guard Date() < deadline, !Task.isCancelled else { return nil }
        let pending = Pending<T>(deadline: deadline)
        return await withTaskCancellationHandler(operation: {
            await withCheckedContinuation { c in
                pending.start(c)
                workers.addOperation {
                    guard !pending.cancellation.isCancelled, Date() < deadline else { pending.finish(nil); return }
                    let value = job(pending.cancellation)
                    if !pending.finish(value), let value { onDiscard(value) }
                }
            }
        }, onCancel: { pending.finish(nil) })
    }
}

private actor DNSCache {
    private var entries: [String:(Date,[String])] = [:]
    func get(_ name: String) -> [String]? {
        guard let (expiry, value) = entries[name], expiry > Date() else { entries.removeValue(forKey: name); return nil }
        return value
    }
    func put(_ name: String, _ value: [String]) {
        guard !value.isEmpty else { return }
        if entries.count >= 4000 { entries.removeAll() }
        // Reference DNS safety cache is 30 minutes; failures are not cached.
        entries[name] = (Date().addingTimeInterval(30 * 60), value)
    }
}

/// Resolves both IPv4 and IPv6 in one system getaddrinfo call. The scanner
/// safety-vets every returned address before choosing and pinning one.
public final class SystemResolver: @unchecked Sendable {
    private let workers = BoundedWork(name: "app.rayfinder.dns", limit: 12)
    private let cache = DNSCache()
    public init() {}
    public func resolve(_ hostname: String, deadline: Date) async -> [String] {
        guard !hostname.isEmpty, hostname.utf8.count <= 253, !hostname.utf8.contains(0), Date() < deadline, !Task.isCancelled else { return [] }
        if IPAddress(hostname) != nil { return [hostname] }
        let key = hostname.lowercased()
        if let cached = await cache.get(key) { return cached }
        let result: [String]? = await workers.run(deadline: deadline) { cancelled in
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            #if canImport(Darwin)
            hints.ai_socktype = SOCK_STREAM
            #else
            hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
            #endif
            var head: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(hostname, nil, &hints, &head) == 0, let first = head else { return nil }
            defer { freeaddrinfo(first) }
            var cursor: UnsafeMutablePointer<addrinfo>? = first, addresses: [String] = []
            while let p = cursor {
                if cancelled.isCancelled { return nil }
                let entry = p.pointee
                if entry.ai_family == AF_INET || entry.ai_family == AF_INET6 {
                    guard let address = entry.ai_addr else { return nil }
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    guard getnameinfo(address, entry.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
                    let value = String(cString: host)
                    // A scoped/invalid address must not be dropped from a mixed
                    // answer: reject the entire response instead.
                    guard IPAddress(value) != nil else { return nil }
                    if !addresses.contains(value) { addresses.append(value) }
                }
                cursor = entry.ai_next
            }
            return addresses.isEmpty ? nil : addresses
        }
        guard let result, !result.isEmpty, Date() < deadline, !Task.isCancelled else { return [] }
        await cache.put(key, result)
        return result
    }
}

/// A TCP-only precheck of the *already pinned IP*. It never resolves a name.
public final class SystemTCP: @unchecked Sendable {
    private let workers = BoundedWork(name: "app.rayfinder.tcp", limit: 50)
    public init() {}
    public func connect(address: String, port: Int, deadline: Date) async -> Bool {
        guard IPAddress(address) != nil, (1...65535).contains(port), Date() < deadline else { return false }
        let result: Bool? = await workers.run(deadline: deadline) { cancelled in
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC; hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV
            #if canImport(Darwin)
            hints.ai_socktype = SOCK_STREAM
            #else
            hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
            #endif
            var head: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(address, String(port), &hints, &head) == 0, let node = head else { return false }
            defer { freeaddrinfo(node) }
            let info = node.pointee, fd = socket(info.ai_family, info.ai_socktype, info.ai_protocol)
            guard fd >= 0, let target = info.ai_addr else { if fd >= 0 { close(fd) }; return false }
            defer { close(fd) }
            let flags = fcntl(fd, F_GETFL, 0)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, !cancelled.isCancelled else { return false }
            if DarwinOrGlibcConnect(fd, target, info.ai_addrlen) == 0 { return !cancelled.isCancelled && Date() < deadline }
            guard errno == EINPROGRESS else { return false }
            while !cancelled.isCancelled {
                let remaining = deadline.timeIntervalSinceNow
                guard remaining > 0 else { return false }
                var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let n = poll(&p, 1, Int32(min(100, max(1, remaining * 1000))))
                if n < 0 && errno == EINTR { continue }
                if n < 0 { return false }
                if n > 0 {
                    guard !cancelled.isCancelled, Date() < deadline, p.revents & Int16(POLLNVAL) == 0 else { return false }
                    var error: Int32 = 0, size = socklen_t(MemoryLayout<Int32>.size)
                    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0
                }
            }
            return false
        }
        return result ?? false
    }
}
private func DarwinOrGlibcConnect(_ fd: Int32, _ address: UnsafePointer<sockaddr>, _ length: socklen_t) -> Int32 {
    #if canImport(Darwin)
    return Darwin.connect(fd, address, length)
    #else
    return Glibc.connect(fd, address, length)
    #endif
}
