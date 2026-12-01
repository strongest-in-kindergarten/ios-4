import Foundation

/// Races a cooperative async operation against a deadline. Structured tasks are
/// awaited on exit; production services must promptly respond to cancellation.
internal enum Deadline {
    static func run<T>(deadline: Date, operation: @escaping () async throws -> T) async throws -> T {
        try Task.checkCancellation()
        let duration = deadline.timeIntervalSinceNow
        guard duration > 0 else { throw CoreError.message("Deadline reached") }
        return try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await operation() }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(min(duration, 31_536_000) * 1_000_000_000))
                throw CoreError.message("Deadline reached")
            }
            defer { group.cancelAll() }
            guard let value = try await group.next() else { throw CoreError.message("Operation failed") }
            try Task.checkCancellation()
            return value
        }
    }
}
