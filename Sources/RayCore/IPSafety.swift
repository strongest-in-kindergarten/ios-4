import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

public struct IPAddress: Equatable {
    public let bytes: [UInt8]
    public init?(_ input: String) {
        var ipv4 = in_addr(), ipv6 = in6_addr()
        if input.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            bytes = withUnsafeBytes(of: ipv4) { Array($0) }; return
        }
        if input.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            bytes = withUnsafeBytes(of: ipv6) { Array($0) }; return
        }
        return nil
    }
    private init(bytes: [UInt8]) { self.bytes = bytes }
    public var mappedIPv4: IPAddress? {
        guard bytes.count == 16, bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 255, bytes[11] == 255 else { return nil }
        return IPAddress(bytes: Array(bytes[12..<16]))
    }
    public var isPrivate: Bool {
        if let mapped = mappedIPv4 { return mapped.isPrivate }
        if bytes.count == 16 {
            return bytes.allSatisfy({ $0 == 0 }) || (bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1)
                || bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) || bytes[0] == 0xff
        }
        let a = bytes[0], b = bytes[1], c = bytes[2]
        return a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && (64...127).contains(b))
            || (a == 169 && b == 254) || (a == 172 && (16...31).contains(b))
            || (a == 192 && b == 168) || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19))
    }
}
public struct CIDR {
    public let bytes: [UInt8]
    public let prefix: Int
    public init?(_ line: String) {
        let stripped = String(line.prefix { $0 != "#" }).trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = stripped.split(separator: "/", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count), let ip = IPAddress(String(parts[0])) else { return nil }
        let bits = parts.count == 1 ? ip.bytes.count * 8 : Int(parts[1])
        guard let bits, (1...(ip.bytes.count * 8)).contains(bits) else { return nil }
        bytes = ip.bytes; prefix = bits
    }
    public func contains(_ address: IPAddress) -> Bool {
        guard address.bytes.count == bytes.count else { return false }
        let whole = prefix / 8, remaining = prefix % 8
        guard bytes.prefix(whole).elementsEqual(address.bytes.prefix(whole)) else { return false }
        if remaining == 0 { return true }
        let mask = UInt8(0xff << (8 - remaining) & 0xff)
        return bytes[whole] & mask == address.bytes[whole] & mask
    }
}
public struct Blocklist {
    private let ranges: [(UInt32, UInt32)]
    public init(_ text: String) {
        var entries: [(UInt32, UInt32)] = []
        for line in text.components(separatedBy: .newlines) {
            guard let cidr = CIDR(line), cidr.bytes.count == 4 else { continue }
            let value = cidr.bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            let mask = UInt32.max << (32 - cidr.prefix)
            entries.append((value & mask, value | ~mask))
        }
        entries.sort { $0.0 < $1.0 }
        var merged: [(UInt32, UInt32)] = []
        for range in entries {
            if let last = merged.last, UInt64(range.0) <= UInt64(last.1) + 1 {
                merged[merged.count - 1].1 = max(last.1, range.1)
            } else { merged.append(range) }
        }
        ranges = merged
    }
    public var count: Int { ranges.count }
    public func contains(_ address: IPAddress) -> Bool {
        let ip = address.mappedIPv4 ?? address
        guard ip.bytes.count == 4 else { return false }
        let value = ip.bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        var lo = 0, hi = ranges.count
        while lo < hi { let mid = (lo + hi) / 2; if ranges[mid].0 <= value { lo = mid + 1 } else { hi = mid } }
        return lo > 0 && value <= ranges[lo - 1].1
    }
}
