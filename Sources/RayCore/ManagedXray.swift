import Foundation

/// Shares one core lifecycle between fast probes and batched verification.
/// Timed-out native calls cannot be forcibly killed; the gate refuses a new
/// managed instance until any late start/stop or probe has actually returned.
private final class CoreGate: @unchecked Sendable {
    private enum Phase { case idle, starting, running, stopping, faulted }
    private let lock = NSLock()
    private var phase: Phase = .idle, epoch = 0, activePings = 0
    func generation() -> Int { lock.lock(); defer { lock.unlock() }; return epoch }
    func beginPing(_ token: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard phase == .idle, token == epoch else { return false }
        activePings += 1; return true
    }
    func endPing() { lock.lock(); activePings -= 1; lock.unlock() }
    func beginStart(_ token: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard phase == .idle, activePings == 0, epoch == token else { return false }
        phase = .starting; return true
    }
    func markRunning(_ token: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard phase == .starting, epoch == token else { return false }
        phase = .running; return true
    }
    func abortBeforeStart() { lock.lock(); if phase == .starting { phase = .idle }; lock.unlock() }
    func invalidate() { lock.lock(); epoch &+= 1; lock.unlock() }
    func beginCleanup(includeStarting: Bool) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard phase == .running || (includeStarting && phase == .starting) else { return false }
        phase = .stopping; return true
    }
    func endCleanup(success: Bool) { lock.lock(); phase = success ? .idle : .faulted; lock.unlock() }
}

/// Actual platform-independent core driver. Apple supplies its CGo invoker;
/// resolver and TCP checks always use the pinned address, not the hostname.
public final class ManagedXray: ScanNetwork, BatchProxyDriver, @unchecked Sendable {
    private let core: CoreInvoker, gate = CoreGate()
    private let coreWork = BoundedWork(name: "app.rayfinder.core", limit: 4)
    private let resolver: SystemResolver, tcpClient: SystemTCP
    public init(core: CoreInvoker, resolver: SystemResolver = SystemResolver(), tcp: SystemTCP = SystemTCP()) {
        self.core = core; self.resolver = resolver; self.tcpClient = tcp
    }
    public func resolve(_ host: String, deadline: Date) async -> [String] { await resolver.resolve(host, deadline: deadline) }
    public func tcp(_ candidate: PinnedCandidate, deadline: Date) async -> Bool {
        await tcpClient.connect(address: candidate.address, port: candidate.original.port, deadline: deadline)
    }
    public func ping(_ candidates: [PinnedCandidate], deadline: Date) async throws -> [ProbeObservation] {
        let token = gate.generation()
        let result: [ProbeObservation]? = await coreWork.run(deadline: deadline) { [self] cancelled in
            guard !cancelled.isCancelled, gate.beginPing(token) else { return nil }
            defer { gate.endPing() }
            guard let values = try? CoreAPI.ping(core, outbounds: candidates.map(\.outbound)), !cancelled.isCancelled else { return nil }
            return values.map { ProbeObservation(success: $0.success, delayMs: $0.delay) }
        }
        guard let result else { throw CoreError.message("Proxy probe failed, timed out, or the core is busy") }
        return result
    }
    private func cleanup(includeStarting: Bool) {
        guard gate.beginCleanup(includeStarting: includeStarting) else { return }
        do { try CoreAPI.stop(core); gate.endCleanup(success: true) }
        catch { gate.endCleanup(success: false) }
    }
    public func start(_ batch: [PinnedCandidate], deadline: Date) async throws -> [Int] {
        guard !batch.isEmpty, Date() < deadline, !Task.isCancelled else { throw CoreError.message("Empty or expired proxy batch") }
        let token = gate.generation()
        let ports: [Int]? = await coreWork.run(deadline: deadline, onDiscard: { [self] (_: [Int]) in
            // A start that finishes after its caller timed out must not leave a
            // managed core running or allow the next scan to overlap it.
            cleanup(includeStarting: true)
        }, job: { [self] cancelled in
            guard !cancelled.isCancelled, gate.beginStart(token) else { return nil }
            var invokedStart = false
            do {
                let ports = try CoreAPI.freePorts(core, count: batch.count)
                guard !cancelled.isCancelled, Date() < deadline else { gate.abortBeforeStart(); return nil }
                invokedStart = true
                try CoreAPI.start(core, outbounds: batch.map(\.outbound), ports: ports)
                guard !cancelled.isCancelled, Date() < deadline, gate.markRunning(token) else { cleanup(includeStarting: true); return nil }
                return ports
            } catch {
                // An unsuccessful native startup may still have opened resources.
                if invokedStart { cleanup(includeStarting: true) } else { gate.abortBeforeStart() }
                return nil
            }
        })
        guard let ports else { throw CoreError.message("Proxy engine failed to start, timed out, or is still busy") }
        // The core binds asynchronously. Check each local inbound before issuing
        // traffic, retrying only startup, never a failed public quality gate.
        for port in ports {
            var ready = false
            for _ in 0..<30 {
                guard Date() < deadline, !Task.isCancelled else { break }
                if await tcpClient.connect(address: "127.0.0.1", port: port, deadline: min(deadline, Date().addingTimeInterval(1))) { ready = true; break }
                do { try await Task.sleep(nanoseconds: 60_000_000) } catch { break }
            }
            if !ready { await stop(); throw CoreError.message("Proxy inbound did not become ready") }
        }
        return ports
    }
    public func stop() async {
        gate.invalidate()
        // A starting operation observes the changed generation and cleans up
        // itself. If stop itself hangs, the gate remains closed until it returns.
        // Cleanup must run even when the scan task itself is cancelled.
        let cleanupTask = Task.detached { [self] in
            await coreWork.run(deadline: Date().addingTimeInterval(5)) { [self] _ in
                cleanup(includeStarting: false); return true
            }
        }
        _ = await cleanupTask.value
    }
    public func client(port: Int, deadline: Date) -> TrafficClient { LocalProxyTraffic(port: port, deadline: deadline) }
}
