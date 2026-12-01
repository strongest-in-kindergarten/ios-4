import Foundation

/// Serializes checkpoints from probe lanes and verification batches into the
/// portable state blob. Links remain exactly as supplied until export.
public final class ScanLedger: ScanProgress, @unchecked Sendable {
    public struct Display {
        public let revision: Int, message: String, done: Int, total: Int, lines: [String], state: AppState
    }
    private let lock = NSLock(), store: StateStore
    private var state: AppState, message = "Ready", done = 0, total = 0, lines: [String] = [], revision = 0
    private let notify: (Display) -> Void
    private let notifications = DispatchQueue(label: "app.rayfinder.ledger.notifications")
    // Queue while holding the lock to preserve the order of concurrent updates.
    private func enqueue(_ value: Display) {
        revision += 1
        let updated = Display(revision: revision, message: value.message, done: value.done, total: value.total, lines: value.lines, state: value.state)
        notifications.async { [notify] in notify(updated) }
    }
    public init(state: AppState, store: StateStore, notify: @escaping (Display) -> Void = { _ in }) {
        self.state = state; self.store = store; self.notify = notify
    }
    private func display() -> Display { Display(revision: revision, message: message, done: done, total: total, lines: lines, state: state) }
    public func snapshot() -> Display { lock.lock(); defer { lock.unlock() }; return display() }
    public func status(_ message: String, done: Int, total: Int) {
        lock.lock(); self.message = message; self.done = done; self.total = total; let value = display(); enqueue(value); lock.unlock()
    }
    public func log(_ message: String) {
        lock.lock(); lines.append(message); if lines.count > 200 { lines.removeFirst(lines.count - 200) }; let value = display(); enqueue(value); lock.unlock()
    }
    public func summary(_ text: String) {
        lock.lock(); state.lastReport = text
        do { try store.save(state) } catch { state.lastError = "Could not save scan summary" }
        let value = display(); enqueue(value); lock.unlock()
    }
    public func probed(_ ids: [String]) throws {
        lock.lock()
        var next = state, seen = Set(next.probedIds)
        for id in ids where seen.insert(id).inserted { next.probedIds.append(id) }
        do { try store.save(next) } catch { lock.unlock(); throw error }
        state = next; let value = display(); enqueue(value); lock.unlock()
    }
    public func verified(_ records: [VerificationRecord]) throws {
        lock.lock()
        var next = state
        let timestamp = Int64(Date().timeIntervalSince1970 * 1000)
        for item in records {
            let id = item.config.id
            if item.outcome.passed {
                var config = item.config
                if let old = next.results.first(where: { $0.id == id }) {
                    config.addedAt = old.addedAt
                    if config.country.isEmpty { config.country = old.country }
                } else if !next.lastNewLinks.contains(config.link) { next.lastNewLinks.append(config.link) }
                next.failedIds.removeValue(forKey: id)
                next.results.removeAll { $0.id == id }; next.results.insert(config, at: 0)
            } else {
                next.failedIds[id] = timestamp
                next.results.removeAll { $0.id == id }
            }
        }
        if next.results.count > next.settings.maxResults { next.results = Array(next.results.prefix(next.settings.maxResults)) }
        do { try store.save(next) } catch { lock.unlock(); throw error }
        state = next; let value = display(); enqueue(value); lock.unlock()
    }
    /// Store the validated blocklist separately before saving its timestamp.
    public func refreshedBlocklist(_ text: String, at: Int64) throws {
        lock.lock(); var next = state; next.settings.cachedBlocklistAt = at
        do { try store.saveBlocklist(text); try store.save(next) } catch { lock.unlock(); throw error }
        state = next; let value = display(); enqueue(value); lock.unlock()
    }
    public func updateSettings(_ settings: Settings) throws {
        lock.lock(); var next = state; next.settings = settings
        do { try store.save(next) } catch { lock.unlock(); throw error }
        state = next; let value = display(); enqueue(value); lock.unlock()
    }
    public func beginScan() throws {
        lock.lock(); var next = state; next.lastNewLinks = []; next.lastError = ""; next.lastReport = ""
        do { try store.save(next) } catch { lock.unlock(); throw error }
        state = next; lines = []; let value = display(); enqueue(value); lock.unlock()
    }
    public func endScan(error: String? = nil) throws {
        lock.lock(); var next = state
        next.lastScan = ISO8601DateFormatter().string(from: Date()); next.lastError = error ?? ""
        do { try store.save(next) } catch { lock.unlock(); throw error }
        state = next; let value = display(); enqueue(value); lock.unlock()
    }
    /// Backfill country codes for old and new results without replacing links.
    public func countries(_ configs: [Config]) throws {
        lock.lock(); var next = state
        let byID = Dictionary(configs.map { ($0.id, $0.country) }, uniquingKeysWith: { _, last in last })
        for i in next.results.indices where next.results[i].country.isEmpty {
            if let cc = byID[next.results[i].id], !Country.flag(cc).isEmpty { next.results[i].country = cc }
        }
        do { try store.save(next) } catch { lock.unlock(); throw error }
        state = next; let value = display(); enqueue(value); lock.unlock()
    }
}
