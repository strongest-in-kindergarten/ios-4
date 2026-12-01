import Foundation

public enum Country {
    public static func flag(_ code: String) -> String {
        let bytes = Array(code.utf8)
        guard bytes.count == 2, bytes.allSatisfy({ (65...90).contains($0) }) else { return "" }
        let a = UnicodeScalar(0x1f1e6 + UInt32(bytes[0] - 65))!, b = UnicodeScalar(0x1f1e6 + UInt32(bytes[1] - 65))!
        return String(a) + String(b)
    }
    public static func badge(_ code: String) -> String {
        let cc = code.trimmingCharacters(in: .whitespacesAndNewlines), emoji = flag(cc)
        return emoji.isEmpty ? "" : emoji + " " + cc
    }
}
public enum Rename {
    /// Reference uses 42 UTF-16 code units (Java String.length), not 42 bytes.
    public static func name(_ config: Config, sites: [Site]) -> String {
        let tags = config.sitesOk.compactMap { key -> String? in
            let label = (sites.first { $0.key == key }?.label ?? key).trimmingCharacters(in: .whitespacesAndNewlines)
            return label.isEmpty ? nil : label.uppercased()
        }
        let country = config.country.trimmingCharacters(in: .whitespacesAndNewlines), flag = Country.flag(country)
        let tail = flag.isEmpty ? "" : " XX 🇦🇦"
        var result = "", included = 0
        for tag in tags {
            if included >= 3 { break }
            let addition = (result.isEmpty ? "" : " · ") + tag
            if result.utf16.count + addition.utf16.count + tail.utf16.count > 42 { break }
            result += addition; included += 1
        }
        if included < tags.count {
            let more = " +\(tags.count - included)"
            if result.utf16.count + more.utf16.count + tail.utf16.count <= 42 { result += more }
        }
        if !flag.isEmpty { if !result.isEmpty { result += " " }; result += country + " " + flag }
        return result
    }
    public static func encodeFragment(_ value: String) -> String {
        var output = ""
        for b in value.utf8 {
            if (65...90).contains(b) || (97...122).contains(b) || (48...57).contains(b) || [45,95,46,126].contains(b) { output.append(Character(UnicodeScalar(b))) }
            else { output += String(format: "%%%02X", b) }
        }
        return output
    }
    /// Replaces ps text in-place in validated JSON. Other fields, their order, numeric
    /// spelling and escapes are left byte-identical, unlike dictionary re-encoding.
    private static func vmessJSON(_ data: Data, name: String) -> Data? {
        guard let root = try? JSONGuard.parse(data) as? [String:Any], !root.isEmpty,
              let quoted = try? Canonical.stringify(name) else { return nil }
        var bytes = Array(data), index = 0, ranges: [Range<Int>] = []
        func whitespace(_ b: UInt8) -> Bool { b == 32 || b == 10 || b == 13 || b == 9 }
        func skipWhitespace() { while index < bytes.count && whitespace(bytes[index]) { index += 1 } }
        func stringEnd(_ start: Int) -> Int? {
            guard start < bytes.count, bytes[start] == 34 else { return nil }
            var i = start + 1, escaped = false
            while i < bytes.count {
                let c = bytes[i]; i += 1
                if escaped { escaped = false } else if c == 92 { escaped = true } else if c == 34 { return i }
            }
            return nil
        }
        func valueEnd(_ start: Int) -> Int? {
            guard start < bytes.count else { return nil }
            if bytes[start] == 34 { return stringEnd(start) }
            if bytes[start] == 123 || bytes[start] == 91 {
                var depth = 0, i = start
                while i < bytes.count {
                    if bytes[i] == 34 { guard let end = stringEnd(i) else { return nil }; i = end; continue }
                    if bytes[i] == 123 || bytes[i] == 91 { depth += 1 }
                    if bytes[i] == 125 || bytes[i] == 93 { depth -= 1; if depth == 0 { return i + 1 } }
                    i += 1
                }
                return nil
            }
            var i = start
            while i < bytes.count && bytes[i] != 44 && bytes[i] != 125 && !whitespace(bytes[i]) { i += 1 }
            return i > start ? i : nil
        }
        skipWhitespace(); guard index < bytes.count, bytes[index] == 123 else { return nil }; index += 1
        var closing = -1
        while index < bytes.count {
            skipWhitespace(); if index < bytes.count && bytes[index] == 125 { closing = index; break }
            let start = index; guard let end = stringEnd(start) else { return nil }
            guard let key = try? JSONSerialization.jsonObject(with: Data(bytes[start..<end]), options: [.fragmentsAllowed]) as? String else { return nil }
            index = end; skipWhitespace(); guard index < bytes.count, bytes[index] == 58 else { return nil }; index += 1; skipWhitespace()
            let valueStart = index; guard let valueFinish = valueEnd(index) else { return nil }
            if key == "ps" { ranges.append(valueStart..<valueFinish) }
            index = valueFinish; skipWhitespace()
            guard index < bytes.count else { return nil }
            if bytes[index] == 44 { index += 1; continue }
            if bytes[index] == 125 { closing = index; break }
            return nil
        }
        guard closing >= 0 else { return nil }
        if ranges.isEmpty { bytes.insert(contentsOf: Array(",\"ps\":\(quoted)".utf8), at: closing) }
        else { for range in ranges.reversed() { bytes.replaceSubrange(range, with: quoted.utf8) } }
        return Data(bytes)
    }
    public static func link(_ config: Config, sites: [Site]) -> String {
        let original = config.link, label = name(config, sites: sites)
        guard !original.isEmpty, !label.isEmpty else { return original }
        var output: String
        if original.lowercased().hasPrefix("vmess://") {
            let body = String(original.dropFirst(8)).components(separatedBy: "#").first ?? ""
            guard let data = Parser.decodeBase64(body), let rewritten = vmessJSON(data, name: label) else { return original }
            output = "vmess://" + rewritten.base64EncodedString()
        } else {
            var base = original.components(separatedBy: "#").first ?? original
            // The source may mislabel VLESS as ss. Normalize only at export; storage remains unchanged.
            if config.proto == "vless" && base.lowercased().hasPrefix("ss://") { base = "vless://" + base.dropFirst(5) }
            output = base + "#" + encodeFragment(label)
        }
        // Fail safe if rewriting changes the actual outbound or produces an invalid link.
        var permissive = Settings(); permissive.allowInsecure = true; permissive.allowUnencrypted = true
        guard let reparsed = Parser.parse(output, settings: permissive), reparsed.id == config.id, reparsed.proto == config.proto, reparsed.host == config.host, reparsed.port == config.port else { return original }
        return output
    }
}
