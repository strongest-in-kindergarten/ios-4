import Foundation

/// Pure source text processing, no network activity.
public enum SourceText {
    private static let link = try! NSRegularExpression(pattern: #"(?<![A-Za-z0-9+.\-])(?:vmess|vless|trojan|ss)://[^\s"'<>]+"#, options: [.caseInsensitive])
    private static let separator = try! NSRegularExpression(pattern: #"[,;|](?=(?i:vmess|vless|trojan|ss)://)"#)
    private static func collect(_ text: String) -> [String] {
        let range = NSRange(text.startIndex..., in: text)
        let split = separator.stringByReplacingMatches(in: text, range: range, withTemplate: "\n")
        return link.matches(in: split, range: NSRange(split.startIndex..., in: split)).compactMap { match in
            guard let range = Range(match.range, in: split) else { return nil }
            var value = String(split[range])
            while let last = value.last, ")]}>.\"'".contains(last) { value.removeLast() }
            guard value.utf16.count > 8, value.utf16.count <= 3000 else { return nil }
            for (a,b) in [("&amp;","&"),("&quot;","\""),("&#39;","'"),("&lt;","<"),("&gt;",">"),("&#38;","&")] { value = value.replacingOccurrences(of: a, with: b) }
            return value
        }
    }
    public static func extract(_ text: String) -> [String] {
        var current = text, result = collect(text)
        // 3 unwraps max; unbounded recursive unwrap previously overflowed Android stack.
        for _ in 0..<3 where result.isEmpty {
            guard let data = Parser.decodeBase64(current), let decoded = String(data: data, encoding: .utf8), !decoded.isEmpty, decoded != current else { break }
            let chars = decoded.utf16, printable = chars.filter { $0 == 10 || $0 == 13 || $0 == 9 || (32..<127).contains($0) }.count
            guard printable >= chars.count * 9 / 10 else { break }
            current = decoded; result = collect(current)
        }
        return result
    }
    public static func mirrors(_ source: String) -> [String] {
        guard let url = URLComponents(string: source), url.scheme == "https", url.host == "raw.githubusercontent.com" else { return [source] }
        let parts = url.path.split(separator: "/").map(String.init)
        guard parts.count >= 4 else { return [source] }
        let refs = parts.count >= 6 && parts[2] == "refs" && parts[3] == "heads"
        let branch = refs ? parts[4] : parts[2], tail = parts.dropFirst(refs ? 5 : 3).joined(separator: "/")
        guard !tail.isEmpty else { return [source] }
        return [source] + ["cdn.jsdelivr.net", "fastly.jsdelivr.net", "gcore.jsdelivr.net"].map { "https://\($0)/gh/\(parts[0])/\(parts[1])@\(branch)/\(tail)" }
    }
}
