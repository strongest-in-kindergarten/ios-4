package com.rayfinder.java;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Tiny JSON reader/writer so the core has no third-party dependencies. */
public final class Json {
    private Json() {}

    // Public config lists are untrusted. A deeply nested payload must be
    // rejected instead of overflowing Android's ~1 MB thread stack.
    private static final int MAX_DEPTH = 64;

    public static Object parse(String text) {
        if (text == null) throw new IllegalArgumentException("null JSON");
        Parser p = new Parser(text);
        Object v = p.value();
        p.ws();
        if (!p.done()) throw new IllegalArgumentException("trailing JSON at " + p.pos);
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> obj(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : new LinkedHashMap<>();
    }

    @SuppressWarnings("unchecked")
    public static List<Object> arr(Object v) {
        return v instanceof List ? (List<Object>) v : new ArrayList<>();
    }

    public static String str(Object v) {
        return v == null ? "" : String.valueOf(v);
    }

    public static int num(Object v, int fallback) {
        if (v instanceof Number) return ((Number) v).intValue();
        try { return Integer.parseInt(String.valueOf(v).trim()); }
        catch (Exception e) { return fallback; }
    }

    public static boolean bool(Object v, boolean fallback) {
        if (v instanceof Boolean) return (Boolean) v;
        if (v == null) return fallback;
        String s = String.valueOf(v).toLowerCase(Locale.ROOT);
        if (s.equals("true") || s.equals("1") || s.equals("yes")) return true;
        if (s.equals("false") || s.equals("0") || s.equals("no")) return false;
        return fallback;
    }

    public static String stringify(Object v) {
        StringBuilder b = new StringBuilder();
        write(v, b, 0);
        return b.toString();
    }

    private static void write(Object v, StringBuilder b, int depth) {
        if (depth > MAX_DEPTH) throw new IllegalArgumentException("JSON nesting too deep");
        if (v == null) { b.append("null"); return; }
        if (v instanceof String) { quote((String) v, b); return; }
        if (v instanceof Boolean || v instanceof Number) { b.append(v); return; }
        if (v instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) b.append(',');
                first = false;
                quote(String.valueOf(e.getKey()), b);
                b.append(':');
                write(e.getValue(), b, depth + 1);
            }
            b.append('}');
            return;
        }
        if (v instanceof Iterable) {
            b.append('[');
            boolean first = true;
            for (Object o : (Iterable<?>) v) {
                if (!first) b.append(',');
                first = false;
                write(o, b, depth + 1);
            }
            b.append(']');
            return;
        }
        quote(String.valueOf(v), b);
    }

    private static void quote(String s, StringBuilder b) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    private static final class Parser {
        private final String s;
        private int pos;
        private int depth;
        Parser(String s) { this.s = s; }
        boolean done() { return pos >= s.length(); }
        void ws() { while (pos < s.length() && Character.isWhitespace(s.charAt(pos))) pos++; }

        Object value() {
            ws();
            if (done()) throw new IllegalArgumentException("unexpected end of JSON");
            char c = s.charAt(pos);
            if (c == '{' || c == '[') {
                if (++depth > MAX_DEPTH) throw new IllegalArgumentException("JSON nesting too deep");
                try {
                    return c == '{' ? object() : array();
                } finally {
                    depth--;
                }
            }
            if (c == '"') return string();
            if (c == 't') return literal("true", Boolean.TRUE);
            if (c == 'f') return literal("false", Boolean.FALSE);
            if (c == 'n') return literal("null", null);
            return number();
        }

        private Object literal(String word, Object value) {
            if (!s.startsWith(word, pos)) throw new IllegalArgumentException("bad JSON at " + pos);
            pos += word.length();
            return value;
        }

        private Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            pos++;
            ws();
            if (!done() && s.charAt(pos) == '}') { pos++; return m; }
            while (true) {
                ws();
                String key = string();
                ws();
                if (done() || s.charAt(pos) != ':') throw new IllegalArgumentException("expected : at " + pos);
                pos++;
                m.put(key, value());
                ws();
                if (done()) throw new IllegalArgumentException("unterminated object");
                char c = s.charAt(pos++);
                if (c == '}') return m;
                if (c != ',') throw new IllegalArgumentException("expected , at " + (pos - 1));
            }
        }

        private List<Object> array() {
            List<Object> a = new ArrayList<>();
            pos++;
            ws();
            if (!done() && s.charAt(pos) == ']') { pos++; return a; }
            while (true) {
                a.add(value());
                ws();
                if (done()) throw new IllegalArgumentException("unterminated array");
                char c = s.charAt(pos++);
                if (c == ']') return a;
                if (c != ',') throw new IllegalArgumentException("expected , at " + (pos - 1));
            }
        }

        private String string() {
            ws();
            if (done() || s.charAt(pos) != '"') throw new IllegalArgumentException("expected string at " + pos);
            pos++;
            StringBuilder b = new StringBuilder();
            while (!done()) {
                char c = s.charAt(pos++);
                if (c == '"') return b.toString();
                if (c == '\\') {
                    if (done()) throw new IllegalArgumentException("bad escape");
                    char e = s.charAt(pos++);
                    switch (e) {
                        case '"': b.append('"'); break;
                        case '\\': b.append('\\'); break;
                        case '/': b.append('/'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'n': b.append('\n'); break;
                        case 'r': b.append('\r'); break;
                        case 't': b.append('\t'); break;
                        case 'u':
                            if (pos + 4 > s.length()) throw new IllegalArgumentException("bad unicode");
                            b.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
                            break;
                        default: throw new IllegalArgumentException("bad escape: " + e);
                    }
                } else b.append(c);
            }
            throw new IllegalArgumentException("unterminated string");
        }

        private Number number() {
            int start = pos;
            while (!done() && "-+.eE0123456789".indexOf(s.charAt(pos)) >= 0) pos++;
            String raw = s.substring(start, pos);
            try {
                if (raw.contains(".") || raw.contains("e") || raw.contains("E")) return Double.parseDouble(raw);
                return Long.parseLong(raw);
            } catch (Exception e) {
                throw new IllegalArgumentException("bad number: " + raw);
            }
        }
    }
}
