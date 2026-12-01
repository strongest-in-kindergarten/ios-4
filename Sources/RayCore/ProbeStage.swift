import Foundation

public struct ProbeObservation { public let success: Bool, delayMs: Int; public init(success: Bool, delayMs: Int) { self.success = success; self.delayMs = delayMs } }
public struct ProbeResult {
    public let alive: [(candidate: PinnedCandidate, pingMs: Int)]
    public let probedIDs: [String], errors: [String]
    public let stoppedEarly: Bool
}
/// Stop probing is not full cancellation: finish existing batches then verify alive results.
public final class ProbeControl: @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private var stopped = false
    public init() {}
    public func requestStop() { lock.lock(); stopped = true; lock.unlock() }
    public func stopRequested() -> Bool { lock.lock(); defer { lock.unlock() }; return stopped }
    fileprivate func whileActive<T>(_ action: () throws -> T) rethrows -> T? {
        lock.lock(); defer { lock.unlock() }
        guard !stopped else { return nil }
        return try action()
    }
}
private actor ProbeQueue {
    let items: [PinnedCandidate], deadline: Date, checkpoint: ([String]) throws -> Void
    var next = 0, probed: [String] = [], alive: [(PinnedCandidate,Int)] = [], errors: [String] = []
    var checkpointFailure: Error?
    init(items: [PinnedCandidate], deadline: Date, checkpoint: @escaping ([String]) throws -> Void) { self.items = items; self.deadline = deadline; self.checkpoint = checkpoint }
    func take(_ control: ProbeControl) throws -> [PinnedCandidate] {
        // The stop flag and batch claim are atomic: once Stop returns, no new
        // batches can be checkpointed. A previously claimed batch may finish.
        try control.whileActive {
            if let checkpointFailure { throw checkpointFailure }
            guard next < items.count, Date() < deadline else { return [] }
            let end = min(items.count, next + 5), batch = Array(items[next..<end])
            let updated = probed + batch.map { $0.original.id }
            do { try checkpoint(updated) } catch { checkpointFailure = error; throw error }
            next = end; probed = updated; return batch
        } ?? []
    }
    func save(_ batch: [PinnedCandidate], _ observations: [ProbeObservation]) {
        guard batch.count == observations.count else { errors.append("Probe result count mismatch"); return }
        for (candidate, result) in zip(batch, observations) where result.success && result.delayMs >= 0 && result.delayMs < 4000 { alive.append((candidate, result.delayMs)) }
    }
    func saveError(_ error: Error) { errors.append(error.localizedDescription) }
    func result(stopped: Bool) -> ProbeResult {
        ProbeResult(alive: alive.sorted { $0.1 < $1.1 }.map { (candidate: $0.0, pingMs: $0.1) }, probedIDs: probed, errors: errors, stoppedEarly: stopped || next < items.count)
    }
}
public enum ProbeStage {
    /// Android measured 1/2/4/8 lanes at 77/75/81/82 per minute. Four lanes,
    /// five per call, 4-second timeout. Do not overlap a managed Xray run.
    public static func run(_ candidates: [PinnedCandidate], control: ProbeControl, deadline: Date, lanes: Int = 4,
                           checkpoint: @escaping ([String]) throws -> Void,
                           ping: @escaping ([PinnedCandidate]) async throws -> [ProbeObservation]) async throws -> ProbeResult {
        let queue = ProbeQueue(items: candidates, deadline: deadline, checkpoint: checkpoint)
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<min(max(lanes, 1), 4) {
                group.addTask {
                    while !Task.isCancelled {
                        let batch = try await queue.take(control)
                        guard !batch.isEmpty else { break }
                        do { await queue.save(batch, try await ping(batch)) }
                        catch { await queue.saveError(error) }
                    }
                }
            }
            try await group.waitForAll()
        }
        let stopped = control.stopRequested()
        return await queue.result(stopped: stopped || Task.isCancelled)
    }
}
