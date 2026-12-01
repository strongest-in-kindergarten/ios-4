package com.rayfinder.java;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Sources {
    // Word-boundary guard, same intent as the Python reference: a scheme glued to other
    // letters ("xxvless://") is not a link.
    private static final Pattern LINK = Pattern.compile(
        "(?<![A-Za-z0-9+.\\-])(?:vmess|vless|trojan|ss)://[^\\s\"'<>]+", Pattern.CASE_INSENSITIVE);

    // A source can be a Base64 subscription, sometimes wrapped more than once.
    // Keep the fallback iterative and bounded: unbounded recursion here used to
    // overflow the 1 MB Android thread stack ("stack size 1043KB error").
    private static final int MAX_BASE64_DEPTH = 3;
    private static final int MAX_BASE64_INPUT = 4 * 1024 * 1024;
    private static final int MAX_DOWNLOAD = 8 * 1024 * 1024;
    private static final int FETCH_THREADS = 4;

    public interface Logger { void log(String message); }
    public interface Cancelled { boolean cancelled(); }

    private Sources() {}

    public static String get(String url, int timeoutMs) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        c.setConnectTimeout(timeoutMs);
        c.setReadTimeout(timeoutMs);
        c.setRequestProperty("User-Agent", "Mozilla/5.0");
        c.setInstanceFollowRedirects(true);
        try {
            int code = c.getResponseCode();
            if (code < 200 || code >= 300) throw new IOException("HTTP " + code);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            try (InputStream in = c.getInputStream()) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (out.size() + n > MAX_DOWNLOAD) throw new IOException("source too large");
                    out.write(buf, 0, n);
                }
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            c.disconnect();
        }
    }

    /** Same three mirrors the working Python agent tries, in the same order. */
    public static List<String> mirrors(String url) {
        List<String> out = new ArrayList<>();
        out.add(url);
        Matcher m = Pattern.compile(
            "^https://raw\\.githubusercontent\\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.*)$"
        ).matcher(url);
        if (m.matches()) {
            String user = m.group(1), repo = m.group(2), branch = m.group(3), path = m.group(4);
            out.add("https://cdn.jsdelivr.net/gh/" + user + "/" + repo + "@" + branch + "/" + path);
            out.add("https://fastly.jsdelivr.net/gh/" + user + "/" + repo + "@" + branch + "/" + path);
            out.add("https://gcore.jsdelivr.net/gh/" + user + "/" + repo + "@" + branch + "/" + path);
        }
        return out;
    }

    public static String mirror(String url) {
        List<String> all = mirrors(url);
        return all.size() > 1 ? all.get(1) : url;
    }

    public static List<String> extract(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        collectLinks(text, out);
        String current = text;
        for (int depth = 0; depth < MAX_BASE64_DEPTH && out.isEmpty(); depth++) {
            String decoded;
            try {
                decoded = decodeBase64(current);
            } catch (Exception e) {
                break; // not Base64 (or empty/invalid) — stop, never recurse
            }
            if (decoded.isEmpty() || decoded.equals(current)) break;
            // Random text often "decodes" to noise. Only keep decoding when the result looks like
            // text a subscription would contain.
            if (!looksLikeSubscription(decoded)) break;
            current = decoded;
            collectLinks(current, out);
        }
        return out;
    }

    /**
     * A list can hold several links on one line, e.g. "vless://a...,vless://b...".
     * A separator is only treated as one when a scheme follows it, so a comma inside a path
     * (or the semicolon in "&amp;") is never mistaken for a separator.
     */
    private static final Pattern LINK_SEPARATOR = Pattern.compile(
        "[,;|](?=(?i:vmess|vless|trojan|ss)://)");

    private static void collectLinks(String text, List<String> out) {
        Matcher m = LINK.matcher(LINK_SEPARATOR.matcher(text).replaceAll("\n"));
        while (m.find()) {
            String link = m.group();
            while (!link.isEmpty() && ")]}>.\"'".indexOf(link.charAt(link.length() - 1)) >= 0) {
                link = link.substring(0, link.length() - 1);
            }
            if (link.length() > 8 && link.length() <= 3000) out.add(unescape(link));
        }
    }

    /** True when a decoded body is plausible subscription text rather than binary noise. */
    private static boolean looksLikeSubscription(String text) {
        if (text.isEmpty()) return false;
        int printable = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f)) printable++;
        }
        return printable >= text.length() * 9 / 10;
    }

    /** Some lists HTML-escape links, turning query separators into "&amp;". */
    private static String unescape(String v) {
        return v.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&#38;", "&");
    }

    public static String decodeBase64(String text) {
        if (text == null) throw new IllegalArgumentException("null base64");
        String trimmed = text.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("empty base64");
        if (trimmed.length() > MAX_BASE64_INPUT) throw new IllegalArgumentException("base64 input too large");

        // Manual whitespace stripping avoids recompiling a regex on every link.
        StringBuilder clean = new StringBuilder(trimmed.length() + 4);
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (Character.isWhitespace(c)) continue;
            if (c == '-') c = '+';
            else if (c == '_') c = '/';
            clean.append(c);
        }
        int rem = clean.length() % 4;
        if (rem == 1) throw new IllegalArgumentException("bad base64 length");
        for (int i = 0; rem != 0 && i < 4 - rem; i++) clean.append('=');
        return decodeStandardBase64(clean);
    }

    /**
     * Standard Base64 with padding. Hand-written for the same reason as the decoder below:
     * java.util.Base64 needs API 26 and this project supports API 23, and android.util.Base64
     * would make the core JVM tests impossible. Used to write a VMess link's remark back into
     * its Base64 JSON body.
     */
    public static String encodeBase64(String text) {
        byte[] bytes = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder((bytes.length + 2) / 3 * 4);
        final String table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        int i = 0;
        while (i + 2 < bytes.length) {
            int n = ((bytes[i] & 0xff) << 16) | ((bytes[i + 1] & 0xff) << 8) | (bytes[i + 2] & 0xff);
            out.append(table.charAt((n >>> 18) & 63)).append(table.charAt((n >>> 12) & 63))
               .append(table.charAt((n >>> 6) & 63)).append(table.charAt(n & 63));
            i += 3;
        }
        int tail = bytes.length - i;
        if (tail == 1) {
            int n = ((bytes[i] & 0xff) << 16);
            out.append(table.charAt((n >>> 18) & 63)).append(table.charAt((n >>> 12) & 63)).append("==");
        } else if (tail == 2) {
            int n = ((bytes[i] & 0xff) << 16) | ((bytes[i + 1] & 0xff) << 8);
            out.append(table.charAt((n >>> 18) & 63)).append(table.charAt((n >>> 12) & 63))
               .append(table.charAt((n >>> 6) & 63)).append('=');
        }
        return out.toString();
    }

    /**
     * Small hand-written Base64 decoder. java.util.Base64 needs API 26 but this project supports
     * API 23, and android.util.Base64 would make the core JVM tests impossible.
     */
    private static String decodeStandardBase64(CharSequence in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length() * 3 / 4);
        for (int i = 0; i < in.length(); i += 4) {
            char c0 = in.charAt(i), c1 = in.charAt(i + 1);
            char c2 = in.charAt(i + 2), c3 = in.charAt(i + 3);
            boolean pad2 = c2 == '=', pad3 = c3 == '=';
            if ((pad2 || pad3) && i + 4 != in.length()) throw new IllegalArgumentException("bad base64 padding");
            if (pad2 && !pad3) throw new IllegalArgumentException("bad base64 padding");
            int v0 = value(c0), v1 = value(c1);
            if (v0 < 0 || v1 < 0) throw new IllegalArgumentException("bad base64 character");
            out.write((v0 << 2) | (v1 >> 4));
            if (!pad2) {
                int v2 = value(c2);
                if (v2 < 0) throw new IllegalArgumentException("bad base64 character");
                out.write(((v1 & 0x0f) << 4) | (v2 >> 2));
                if (!pad3) {
                    int v3 = value(c3);
                    if (v3 < 0) throw new IllegalArgumentException("bad base64 character");
                    out.write(((v2 & 0x03) << 6) | v3);
                }
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static int value(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    }

    public static final class Result {
        public final List<Models.Candidate> candidates = new ArrayList<>();
        public int rawCount;
        public final List<String> failures = new ArrayList<>();
    }

    private static final class Outcome {
        final String url;
        final List<String> links = new ArrayList<>();
        boolean failed;
        Outcome(String url) { this.url = url; }
    }

    /** Fetch in parallel like the Python agent; a slow source must not hold up the whole scan. */
    public static Result fetch(List<String> sources, Logger logger, Cancelled cancelled) {
        Result result = new Result();
        Set<String> seen = new HashSet<>();
        List<String> ordered = new ArrayList<>();
        for (String s : Models.PRIORITY_SOURCES) if (sources.contains(s)) ordered.add(s);
        for (String s : sources) if (!Models.PRIORITY_SOURCES.contains(s)) ordered.add(s);

        ExecutorService pool = Executors.newFixedThreadPool(FETCH_THREADS, r -> {
            Thread t = new Thread(r, "rayfinder-fetch");
            t.setDaemon(true);
            return t;
        });
        List<Future<Outcome>> futures = new ArrayList<>();
        for (String url : ordered) {
            if (cancelled != null && cancelled.cancelled()) break;
            futures.add(pool.submit((Callable<Outcome>) () -> fetchOne(url, logger, cancelled)));
        }
        // Futures are collected in priority order so duplicates keep the preferred source.
        for (Future<Outcome> f : futures) {
            try {
                Outcome o = f.get();
                result.rawCount += o.links.size();
                int added = 0;
                for (String link : o.links) {
                    if (seen.add(link)) {
                        result.candidates.add(new Models.Candidate(link, o.url));
                        added++;
                    }
                }
                if (o.failed) result.failures.add(o.url);
                if (logger != null) logger.log(host(o.url) + ": " + o.links.size() + " found, " + added + " new");
            } catch (Exception e) {
                if (logger != null) logger.log("source interrupted");
            }
        }
        pool.shutdownNow();
        return result;
    }

    private static Outcome fetchOne(String url, Logger logger, Cancelled cancelled) {
        Outcome outcome = new Outcome(url);
        for (String candidateUrl : mirrors(url)) {
            if (cancelled != null && cancelled.cancelled()) break;
            try {
                String text = get(candidateUrl, 20000);
                outcome.links.addAll(extract(text));
                if (!candidateUrl.equals(url) && logger != null) logger.log("mirror OK: " + host(url));
                return outcome;
            } catch (Exception ignored) {
                // try the next mirror
            }
        }
        outcome.failed = true;
        if (logger != null) logger.log("failed: " + host(url));
        return outcome;
    }

    private static String host(String url) {
        try { return new URL(url).getHost(); } catch (Exception e) { return url; }
    }
}
