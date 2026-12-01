import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public protocol TextFetching { func fetch(_ url: String) async throws -> String }
public enum DownloadError: LocalizedError {
    case invalidURL, http(Int), tooLarge, invalidResponse
    public var errorDescription: String? {
        switch self { case .invalidURL: return "Invalid URL"; case .http(let n): return "HTTP \(n)"; case .tooLarge: return "Download exceeds limit"; case .invalidResponse: return "Invalid HTTP response" }
    }
}
private final class SourceDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let limit: Int
    let lock = NSLock()
    var data = Data(), error: Error?, completion: CheckedContinuation<String,Error>?
    var session: URLSession?, task: URLSessionDataTask?, cancelled = false
    init(limit: Int) { self.limit = limit }
    func start(_ url: URL, config: URLSessionConfiguration, completion: CheckedContinuation<String,Error>) {
        lock.lock(); self.completion = completion
        if cancelled { self.completion = nil; lock.unlock(); completion.resume(throwing: CancellationError()); return }
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil); self.session = session
        var request = URLRequest(url: url); request.timeoutInterval = 30; request.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
        let task = session.dataTask(with: request); self.task = task; lock.unlock(); task.resume()
    }
    func cancel() { lock.lock(); cancelled = true; let task = self.task; lock.unlock(); task?.cancel() }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        lock.lock()
        if let http = response as? HTTPURLResponse {
            if !(200...299).contains(http.statusCode) { error = DownloadError.http(http.statusCode) }
            else if response.expectedContentLength > Int64(limit) { error = DownloadError.tooLarge }
        } else { error = DownloadError.invalidResponse }
        let allow = error == nil; lock.unlock(); completionHandler(allow ? .allow : .cancel)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        lock.lock()
        if chunk.count > limit - data.count { error = DownloadError.tooLarge; lock.unlock(); dataTask.cancel(); return }
        data.append(chunk); lock.unlock()
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError err: Error?) {
        lock.lock(); let continuation = completion; completion = nil
        let finalError = error ?? (cancelled ? CancellationError() : err)
        let text = String(decoding: data, as: UTF8.self); self.task = nil; self.session = nil; lock.unlock()
        session.finishTasksAndInvalidate()
        if let finalError { continuation?.resume(throwing: finalError) } else { continuation?.resume(returning: text) }
    }
}
public struct SourceDownloader: TextFetching {
    private let configuration: URLSessionConfiguration
    public let limit: Int
    public init(configuration: URLSessionConfiguration = .ephemeral, limit: Int = 8*1024*1024) { self.configuration = configuration; self.limit = limit }
    public func fetch(_ url: String) async throws -> String {
        guard limit > 0, let address = URL(string: url), ["http","https"].contains(address.scheme?.lowercased() ?? ""), address.host != nil else { throw DownloadError.invalidURL }
        let delegate = SourceDelegate(limit: limit)
        return try await withTaskCancellationHandler(operation: {
            try await withCheckedThrowingContinuation { continuation in delegate.start(address, config: configuration, completion: continuation) }
        }, onCancel: { delegate.cancel() })
    }
}
public struct SourceResult {
    public let source: String, links: [String], usedURL: String?, errors: [String]
}
public enum SourceFetcher {
    public static func fetchOne(_ source: String, using fetcher: TextFetching) async -> SourceResult {
        var errors: [String] = []
        for url in SourceText.mirrors(source) {
            if Task.isCancelled { break }
            do { return SourceResult(source: source, links: SourceText.extract(try await fetcher.fetch(url)), usedURL: url, errors: errors) }
            catch { errors.append("\(url): \(error.localizedDescription)") }
        }
        return SourceResult(source: source, links: [], usedURL: nil, errors: errors)
    }
    /// Four workers, return results in configured source order regardless of completion order.
    public static func fetchAll(_ sources: [String], using fetcher: TextFetching = SourceDownloader()) async -> [SourceResult] {
        var results: [Int:SourceResult] = [:]
        await withTaskGroup(of: (Int,SourceResult).self) { group in
            var next = 0
            while next < min(4, sources.count) { let i = next; next += 1; group.addTask { (i, await fetchOne(sources[i], using: fetcher)) } }
            while let (index, result) = await group.next() {
                results[index] = result
                if next < sources.count && !Task.isCancelled { let i = next; next += 1; group.addTask { (i, await fetchOne(sources[i], using: fetcher)) } }
            }
        }
        return results.keys.sorted().compactMap { results[$0] }
    }
}
