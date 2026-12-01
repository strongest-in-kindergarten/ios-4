import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Ephemeral HTTP client routed only through an explicitly configured loopback
/// Xray inbound. No custom trust delegate is installed: TLS uses system trust.
/// The Apple networking implementation must be exercised on iOS before use.
public struct LocalProxyTraffic: TrafficClient {
    private let port: Int, deadline: Date
    private let testProtocols: [AnyClass]?
    private let rawDiagnostic: ((RawHTTP204.Event) -> Void)?
    public init(port: Int, deadline: Date) { self.port = port; self.deadline = deadline; self.testProtocols = nil; self.rawDiagnostic = nil }
    // Internal injection for deterministic URLProtocol unit tests; never used by app callers.
    init(port: Int, deadline: Date, testProtocols: [AnyClass]) { self.port = port; self.deadline = deadline; self.testProtocols = testProtocols; self.rawDiagnostic = nil }
    // Internal diagnostic injection: exercises the identical production path.
    init(port: Int, deadline: Date, rawDiagnostic: @escaping (RawHTTP204.Event) -> Void) { self.port = port; self.deadline = deadline; self.testProtocols = nil; self.rawDiagnostic = rawDiagnostic }
    public func fetch(_ url: String, limit: Int, timeout: TimeInterval) async -> TrafficResponse? {
        guard (1...65535).contains(port), (1...100000).contains(limit), timeout.isFinite, timeout > 0,
              let address = URL(string: url), let host = address.host, !host.isEmpty,
              ["http", "https"].contains(address.scheme?.lowercased() ?? ""), address.user == nil, address.password == nil,
              !Safety.isPrivate(host), Date() < deadline, !Task.isCancelled else { return nil }
        let duration = min(timeout, deadline.timeIntervalSinceNow)
        guard duration > 0 else { return nil }
        if limit == 1 && testProtocols == nil {
            // libXray's HTTP proxy normalizes 204 responses and erases illegal
            // bodies. CONNECT tunnelling preserves the target's response bytes.
            if address.scheme?.lowercased() == "http" { return await RawHTTP204.fetch(address, port: port, timeout: duration, diagnostic: rawDiagnostic) }
            // Decrypt bytes inside the CONNECT tunnel with normal hostname-aware
            // system certificate validation. Unsupported platforms fail closed.
            return await RawHTTP204.fetch(address, port: port, timeout: duration, diagnostic: rawDiagnostic, useTLS: true)
        }
        #if canImport(FoundationNetworking)
        // Linux FoundationNetworking did not honor connectionProxyDictionary in
        // a live test: HTTPS reached sites directly, outside the Xray inbound.
        // Never count that as proxy traffic. Injectable URLProtocol unit tests are
        // still allowed; the Apple implementation is separately simulator-tested.
        if testProtocols == nil { return nil }
        #endif
        let worker = ProxyRequest(port: port, limit: limit, timeout: duration, testProtocols: testProtocols)
        return await withTaskCancellationHandler(operation: {
            await withCheckedContinuation { continuation in worker.start(address, continuation: continuation) }
        }, onCancel: { worker.cancel() })
    }
}

private final class ProxyRequest: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let lock = NSLock(), port: Int, limit: Int, timeout: TimeInterval
    private let testProtocols: [AnyClass]?
    private var continuation: CheckedContinuation<TrafficResponse?, Never>?, session: URLSession?, task: URLSessionDataTask?, timer: DispatchSourceTimer?
    private var cancelled = false, rejected = false, hitLimit = false
    private var status: Int?, started: TimeInterval?, finished: TimeInterval?, body = Data()
    init(port: Int, limit: Int, timeout: TimeInterval, testProtocols: [AnyClass]?) { self.port = port; self.limit = limit; self.timeout = timeout; self.testProtocols = testProtocols }
    func start(_ url: URL, continuation: CheckedContinuation<TrafficResponse?, Never>) {
        lock.lock()
        if cancelled { lock.unlock(); continuation.resume(returning: nil); return }
        self.continuation = continuation
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil; config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpShouldSetCookies = false; config.timeoutIntervalForRequest = timeout; config.timeoutIntervalForResource = timeout
        if let testProtocols { config.protocolClasses = testProtocols }
        config.connectionProxyDictionary = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": port,
                                            "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": port]
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        self.session = session
        var request = URLRequest(url: url); request.timeoutInterval = timeout
        request.setValue("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124 Mobile Safari/537.36", forHTTPHeaderField: "User-Agent")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        let task = session.dataTask(with: request); self.task = task
        let timer = DispatchSource.makeTimerSource(queue: .global()); self.timer = timer
        timer.schedule(deadline: .now() + timeout); timer.setEventHandler { [weak self] in self?.cancel() }; timer.resume()
        lock.unlock(); task.resume()
    }
    func cancel() { lock.lock(); cancelled = true; let task = self.task; lock.unlock(); task?.cancel() }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        lock.lock()
        if let http = response as? HTTPURLResponse {
            status = http.statusCode; started = ProcessInfo.processInfo.systemUptime
            // URLSession may hide an illegal 204 body; reject explicit framing
            // that says a body exists. Unframed malformed responses need separate
            // platform validation and must not be claimed fully protected yet.
            if http.statusCode == 204 {
                if let value = http.value(forHTTPHeaderField: "Content-Length"), Int64(value.trimmingCharacters(in: .whitespaces)) != 0 { rejected = true }
                if http.value(forHTTPHeaderField: "Transfer-Encoding") != nil { rejected = true }
            }
        } else { rejected = true }
        let allow = !rejected && !cancelled; lock.unlock()
        completionHandler(allow ? .allow : .cancel)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        let amount = min(data.count, max(0, limit - body.count)); body.append(data.prefix(amount))
        if body.count >= limit && !cancelled { hitLimit = true; finished = ProcessInfo.processInfo.systemUptime }
        let stop = hitLimit; lock.unlock()
        if stop { dataTask.cancel() }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        // Every redirect must still use this session's explicit proxy, and cannot
        // redirect to local targets, file URLs or embedded credentials.
        guard let url = request.url, let host = url.host, ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
              url.user == nil, url.password == nil, !Safety.isPrivate(host) else { completionHandler(nil); return }
        completionHandler(request)
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock(); let continuation = self.continuation; self.continuation = nil
        let end = finished ?? ProcessInfo.processInfo.systemUptime
        let response: TrafficResponse?
        if !cancelled && !rejected && (error == nil || hitLimit), let code = status, let start = started {
            response = TrafficResponse(status: code, body: body, bodySeconds: max(0, end - start))
        } else { response = nil }
        let timer = self.timer; self.timer = nil; self.task = nil; self.session = nil
        lock.unlock(); timer?.cancel(); session.finishTasksAndInvalidate(); continuation?.resume(returning: response)
    }
}
