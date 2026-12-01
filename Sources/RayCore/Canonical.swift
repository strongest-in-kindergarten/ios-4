import Foundation
import CoreFoundation

public enum JSONGuard {
    /// Scan bytes before Foundation parses untrusted input. Only containers count;
    /// brackets and escaped quotes inside JSON strings do not.
    public static func depthValid(_ data: Data, maxDepth: Int = 64) -> Bool {
        var depth = 0, quoted = false, escaped = false
        for c in data {
            if quoted {
                if escaped { escaped = false }
                else if c == 92 { escaped = true }
                else if c == 34 { quoted = false }
            } else if c == 34 { quoted = true }
            else if c == 91 || c == 123 { depth += 1; if depth > maxDepth { return false } }
            else if c == 93 || c == 125 { depth -= 1; if depth < 0 { return false } }
        }
        return depth == 0 && !quoted
    }
    public static func parse(_ data: Data) throws -> Any {
        guard depthValid(data) else { throw CoreJSONError.invalid("JSON nesting too deep or unbalanced") }
        return try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
    }
}
public enum CoreJSONError: Error { case invalid(String) }
public enum Canonical {
    private static func quote(_ text: String) -> String {
        var result = "\""
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 34: result += "\\\""
            case 92: result += "\\\\"
            case 10: result += "\\n"
            case 13: result += "\\r"
            case 9: result += "\\t"
            case 0..<32: result += String(format: "\\u%04x", scalar.value)
            default: result.unicodeScalars.append(scalar)
            }
        }
        return result + "\""
    }
    public static func stringify(_ value: Any, depth: Int = 0) throws -> String {
        guard depth <= 64 else { throw CoreJSONError.invalid("JSON nesting too deep") }
        if value is NSNull { return "null" }
        if let text = value as? String { return quote(text) }
        if let n = value as? NSNumber {
            if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
            guard n.doubleValue.isFinite else { throw CoreJSONError.invalid("Non-finite number") }
            return n.stringValue
        }
        if let array = value as? [Any] {
            return "[" + (try array.map { try stringify($0, depth: depth + 1) }).joined(separator: ",") + "]"
        }
        if let dictionary = value as? [String:Any] {
            let keys = dictionary.keys.sorted { Array($0.utf16).lexicographicallyPrecedes(Array($1.utf16)) }
            let entries = try keys.map { key in quote(key) + ":" + (try stringify(dictionary[key]!, depth: depth + 1)) }
            return "{" + entries.joined(separator: ",") + "}"
        }
        throw CoreJSONError.invalid("Unsupported JSON value")
    }
    /// Same FNV-1a 32-bit over compact, recursively sorted JSON as Safety.java.
    public static func endpointKey(_ outbound: [String:Any]) throws -> String {
        let json = try stringify(outbound)
        var hash: UInt32 = 0x811c9dc5
        for byte in json.utf8 { hash ^= UInt32(byte); hash = hash &* 0x01000193 }
        return String(format: "%08x", hash)
    }
}
