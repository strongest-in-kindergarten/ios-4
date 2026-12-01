import Foundation
import CoreFoundation

/// Codable representation of untrusted JSON outbounds; no implicit String casts.
public enum JSONValue: Codable {
    case null, boolean(Bool), integer(Int64), number(Double), string(String), array([JSONValue]), object([String:JSONValue])
    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let value = try? c.decode(Bool.self) { self = .boolean(value) }
        else if let value = try? c.decode(Int64.self) { self = .integer(value) }
        else if let value = try? c.decode(Double.self) { self = .number(value) }
        else if let value = try? c.decode(String.self) { self = .string(value) }
        else if let value = try? c.decode([JSONValue].self) { self = .array(value) }
        else { self = .object(try c.decode([String:JSONValue].self)) }
    }
    public init(any: Any) throws {
        if any is NSNull { self = .null }
        else if let value = any as? String { self = .string(value) }
        else if let value = any as? NSNumber {
            if CFGetTypeID(value) == CFBooleanGetTypeID() { self = .boolean(value.boolValue) }
            else if ["f", "d"].contains(String(cString: value.objCType)) {
                guard value.doubleValue.isFinite else { throw CoreJSONError.invalid("Non-finite number") }
                self = .number(value.doubleValue)
            } else { self = .integer(value.int64Value) }
        } else if let value = any as? [Any] { self = .array(try value.map { try JSONValue(any: $0) }) }
        else if let value = any as? [String:Any] { self = .object(try value.mapValues { try JSONValue(any: $0) }) }
        else { throw CoreJSONError.invalid("Unsupported JSON value") }
    }
    public var any: Any {
        switch self {
        case .null: return NSNull()
        case .boolean(let x): return x
        case .integer(let x): return x
        case .number(let x): return x
        case .string(let x): return x
        case .array(let x): return x.map(\.any)
        case .object(let x): return x.mapValues(\.any)
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .boolean(let x): try c.encode(x)
        case .integer(let x): try c.encode(x)
        case .number(let x): try c.encode(x)
        case .string(let x): try c.encode(x)
        case .array(let x): try c.encode(x)
        case .object(let x): try c.encode(x)
        }
    }
}
