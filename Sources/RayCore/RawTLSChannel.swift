#if canImport(Darwin) && canImport(Security)
import Foundation
import Darwin
import Security

/// Raw TLS over an existing CONNECT tunnel. This is kept internal: production
/// trust always uses system roots and the requested hostname. A test-only root
/// can be injected by @testable simulator tests, never via the public client.
internal final class RawTLSChannel {
    private final class SocketState {
        let fd: Int32, ready: (Int16) -> Bool
        init(fd: Int32, ready: @escaping (Int16) -> Bool) { self.fd = fd; self.ready = ready }
    }
    private static func readCallback(_ connection: SSLConnectionRef, _ data: UnsafeMutableRawPointer, _ length: UnsafeMutablePointer<Int>) -> OSStatus {
        let state = Unmanaged<SocketState>.fromOpaque(connection).takeUnretainedValue()
        let requested = length.pointee
        guard requested > 0 else { length.pointee = 0; return errSecSuccess }
        while state.ready(Int16(POLLIN)) {
            let n = recv(state.fd, data, requested, 0)
            if n > 0 { length.pointee = n; return n == requested ? errSecSuccess : errSSLWouldBlock }
            if n == 0 { length.pointee = 0; return errSSLClosedAbort }
            if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
            length.pointee = 0; return errSecIO
        }
        length.pointee = 0; return errSSLClosedAbort
    }
    private static func writeCallback(_ connection: SSLConnectionRef, _ data: UnsafeRawPointer, _ length: UnsafeMutablePointer<Int>) -> OSStatus {
        let state = Unmanaged<SocketState>.fromOpaque(connection).takeUnretainedValue()
        let requested = length.pointee
        guard requested > 0 else { length.pointee = 0; return errSecSuccess }
        while state.ready(Int16(POLLOUT)) {
            let n = send(state.fd, data, requested, 0)
            if n > 0 { length.pointee = n; return n == requested ? errSecSuccess : errSSLWouldBlock }
            if n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
            length.pointee = 0; return errSecIO
        }
        length.pointee = 0; return errSSLClosedAbort
    }
    private let context: SSLContext, state: SocketState
    private init(context: SSLContext, state: SocketState) { self.context = context; self.state = state }
    deinit { SSLClose(context) }
    static func open(fd: Int32, hostname: String, ready: @escaping (Int16) -> Bool, testAnchorDER: Data? = nil) -> RawTLSChannel? {
        guard let context = SSLCreateContext(kCFAllocatorDefault, .clientSide, .streamType) else { return nil }
        let state = SocketState(fd: fd, ready: ready)
        guard SSLSetIOFuncs(context, { RawTLSChannel.readCallback($0, $1, $2) }, { RawTLSChannel.writeCallback($0, $1, $2) }) == errSecSuccess,
              SSLSetConnection(context, Unmanaged.passUnretained(state).toOpaque()) == errSecSuccess,
              hostname.withCString({ SSLSetPeerDomainName(context, $0, hostname.utf8.count) }) == errSecSuccess,
              SSLSetSessionOption(context, .breakOnServerAuth, true) == errSecSuccess else { return nil }
        var authenticated = false
        while true {
            let status = SSLHandshake(context)
            if status == errSSLPeerAuthCompleted {
                var trust: SecTrust?
                guard SSLCopyPeerTrust(context, &trust) == errSecSuccess, let trust,
                      SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, hostname as CFString)) == errSecSuccess else { return nil }
                if let testAnchorDER {
                    guard let anchor = SecCertificateCreateWithData(nil, testAnchorDER as CFData),
                          SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
                          SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else { return nil }
                }
                guard SecTrustEvaluateWithError(trust, nil) else { return nil }
                authenticated = true
                continue
            }
            if status == errSSLWouldBlock { continue }
            guard status == errSecSuccess, authenticated else { return nil }
            return RawTLSChannel(context: context, state: state)
        }
    }
    func write(_ string: String) -> Bool {
        let bytes = Array(string.utf8); var cursor = 0
        while cursor < bytes.count {
            var processed = 0
            let status = bytes.withUnsafeBytes { raw in SSLWrite(context, raw.baseAddress!.advanced(by: cursor), bytes.count - cursor, &processed) }
            cursor += processed
            if status == errSecSuccess { continue }
            if status == errSSLWouldBlock { continue }
            return false
        }
        return true
    }
    /// Data() means an authenticated TLS close-notify; nil is failure/timeout.
    func read() -> Data? {
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            var processed = 0
            let status = SSLRead(context, &buffer, buffer.count, &processed)
            if processed > 0 { return Data(buffer.prefix(processed)) }
            if status == errSSLClosedGraceful { return Data() }
            if status == errSSLWouldBlock { continue }
            return nil
        }
    }
}
#endif
