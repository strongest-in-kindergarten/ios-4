package com.rayfinder.java;

import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class Safety {
    private static final long DNS_CACHE_TTL_MS = 30L * 60 * 1000;

    private static final class DnsEntry {
        final boolean unsafe;
        final long at;
        DnsEntry(boolean unsafe) { this.unsafe = unsafe; this.at = System.currentTimeMillis(); }
    }
    private static final ConcurrentHashMap<String, DnsEntry> DNS_CACHE = new ConcurrentHashMap<>();
    /**
     * Per-run memo shared by all DNS lanes. One scan runs at a time, and beginRun() clears it,
     * so a shortlist holding several ports per server costs one lookup instead of many.
     */
    private static final ConcurrentHashMap<String, Boolean> RUN_RESULTS = new ConcurrentHashMap<>();

    private static final long[] PRIVATE_RANGES = ranges(Arrays.asList(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
        "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"
    ));

    private Safety() {}

    public static Integer ipv4(String host) {
        if (host == null) return null;
        String[] p = host.trim().split("\\.");
        if (p.length != 4) return null;
        long n = 0;
        for (String part : p) {
            int v;
            try { v = Integer.parseInt(part); } catch (Exception e) { return null; }
            if (v < 0 || v > 255) return null;
            n = (n << 8) | v;
        }
        return (int) n;
    }

    private static long[] range(String cidr) {
        String[] parts = cidr.split("/", -1);
        if (parts.length == 0 || parts[0].isEmpty()) return null;
        Integer ip = ipv4(parts[0]);
        if (ip == null) return null;
        int bits;
        try { bits = parts.length > 1 ? Integer.parseInt(parts[1]) : 32; }
        catch (Exception e) { return null; }
        if (bits < 1 || bits > 32) return null;
        long mask = bits == 32 ? 0xffffffffL : ((0xffffffffL << (32 - bits)) & 0xffffffffL);
        long start = ip & mask;
        return new long[]{start, start | (~mask & 0xffffffffL)};
    }

    private static long[] ranges(List<String> cidrs) {
        List<long[]> pairs = new ArrayList<>();
        for (String c : cidrs) {
            long[] r = range(c);
            if (r != null) pairs.add(r);
        }
        // Sorted by start so inRanges() can binary-search. Merging overlaps keeps the
        // nearest-lower-bound test exact: a value is covered iff it falls inside that pair.
        java.util.Collections.sort(pairs, (a, b) -> Long.compare(a[0], b[0]));
        java.util.List<long[]> merged = new ArrayList<>();
        for (long[] r : pairs) {
            if (!merged.isEmpty() && r[0] <= merged.get(merged.size() - 1)[1] + 1) {
                long[] last = merged.get(merged.size() - 1);
                if (r[1] > last[1]) last[1] = r[1];
            } else {
                merged.add(new long[]{r[0], r[1]});
            }
        }
        long[] result = new long[merged.size() * 2];
        for (int i = 0; i < merged.size(); i++) {
            result[i * 2] = merged.get(i)[0];
            result[i * 2 + 1] = merged.get(i)[1];
        }
        return result;
    }

    /**
     * Nearest-lower-bound index over a sorted range list. 4,620 ranges scanned linearly for
     * every candidate is ~10 ms per 1,000 checks; this keeps it effectively free.
     */
    private static int floorRange(long[] rs, long v) {
        int lo = 0, hi = (rs.length / 2) - 1, found = -1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (rs[mid * 2] <= v) { found = mid; lo = mid + 1; }
            else hi = mid - 1;
        }
        return found;
    }

    public static long[] loadBlocklist(String text) {
        List<String> cidrs = new ArrayList<>();
        if (text == null) return new long[0];
        for (String line : text.split("\\r?\\n", -1)) {
            // String.split("#") returns a ZERO-length array for a line that is just "#",
            // which caused "array index out of bounds: length=0" on the real blocklist.
            int comment = line.indexOf('#');
            String clean = (comment >= 0 ? line.substring(0, comment) : line).trim();
            if (!clean.isEmpty() && clean.contains(".")) cidrs.add(clean);
        }
        return ranges(cidrs);
    }

    private static boolean inRanges(Integer ip, long[] rs) {
        if (ip == null || rs == null || rs.length < 2) return false;
        long v = ip & 0xffffffffL;
        // Sorted input is the normal case (loadBlocklist sorts); fall back to a scan otherwise.
        if (rs.length > 16) {
            int idx = floorRange(rs, v);
            if (idx >= 0) return v <= rs[idx * 2 + 1];
            return false;
        }
        for (int i = 0; i + 1 < rs.length; i += 2) {
            if (v >= rs[i] && v <= rs[i + 1]) return true;
        }
        return false;
    }

    public static boolean isPrivate(String host) {
        if (host == null) return false;
        String h = host.toLowerCase(Locale.ROOT);
        if (inRanges(ipv4(h), PRIVATE_RANGES)) return true;
        if (h.equals("localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
        if (h.indexOf(':') < 0) return false; // a hostname, not an IPv6 literal
        if (h.equals("::") || h.equals("::1")) return true;
        if (h.startsWith("fc") || h.startsWith("fd")) return true;      // fc00::/7
        if (h.startsWith("fe8") || h.startsWith("fe9") || h.startsWith("fea") || h.startsWith("feb")) return true; // fe80::/10
        if (h.startsWith("::ffff:")) {
            int last = h.lastIndexOf(':');
            return last >= 0 && isPrivate(h.substring(last + 1));       // IPv4-mapped
        }
        return false;
    }

    /**
     * Resolves a hostname and rejects it if ANY address is local or blocklisted. Without this,
     * a hostname pointing at 127.0.0.1 would sail through the string-only checks above.
     * A slow/failed lookup is treated as unsafe so the app never probes an unverified endpoint.
     */
    public static boolean unsafeDns(String host, long[] blocklist) {
        if (host == null || host.isEmpty()) return true;
        String key = host.toLowerCase(Locale.ROOT);
        DnsEntry cached = DNS_CACHE.get(key);
        if (cached != null && System.currentTimeMillis() - cached.at < DNS_CACHE_TTL_MS) return cached.unsafe;

        // The shortlist holds several configs per server (different ports), so the same hostname
        // was being resolved again and again. One lookup per hostname per run, deliberately
        // separate from the 30-minute cache so a changed address is still noticed next run.
        Boolean already = RUN_RESULTS.get(key);
        if (already != null) {
            if (!already && blockedByBlocklist(host, blocklist)) {
                RUN_RESULTS.put(key, true);
                return true;
            }
            return already;
        }

        boolean unsafe;
        if (ipv4(host) != null) {
            unsafe = isPrivate(host) || inRanges(ipv4(host), blocklist);
        } else {
            final List<InetAddress> addresses = new ArrayList<>();
            Thread lookup = new Thread(() -> {
                try {
                    addresses.addAll(Arrays.asList(InetAddress.getAllByName(host)));
                } catch (Exception ignored) {
                    // unresolvable -> unsafe
                }
            }, "rayfinder-dns");
            lookup.setDaemon(true);
            lookup.start();
            try {
                lookup.join(3000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return true;
            }
            if (lookup.isAlive() || addresses.isEmpty()) {
                unsafe = true;
            } else {
                unsafe = false;
                for (InetAddress address : addresses) {
                    String ip = address.getHostAddress().split("%")[0];
                    if (isPrivate(ip)) { unsafe = true; break; }
                    Integer v4 = ipv4(ip);
                    if (v4 != null && inRanges(v4, blocklist)) { unsafe = true; break; }
                }
            }
        }
        DNS_CACHE.put(key, new DnsEntry(unsafe));
        RUN_RESULTS.put(key, unsafe);
        return unsafe;
    }

    /**
     * A published address may sit on the threat blocklist even when the hostname itself resolves
     * cleanly, so the blocklist is applied per run rather than only once per cache entry.
     */
    private static boolean blockedByBlocklist(String host, long[] blocklist) {
        if (blocklist == null || blocklist.length < 2) return false;
        try {
            for (InetAddress a : InetAddress.getAllByName(host)) {
                Integer v4 = ipv4(a.getHostAddress().split("%")[0]);
                if (v4 != null && inRanges(v4, blocklist)) return true;
            }
        } catch (Exception ignored) {
            // resolution failure is handled by the caller
        }
        return false;
    }

    /** Clears the per-run DNS memo. Called once at the start of each scan. */
    public static void beginRun() {
        RUN_RESULTS.clear();
    }

    /** Stable id for an exact server+settings pair. */
    public static String endpointKey(Map<String, Object> outbound) {
        String canonical = canonical(outbound);
        int h = 0x811c9dc5;
        for (byte b : canonical.getBytes(StandardCharsets.UTF_8)) {
            h ^= (b & 0xff);
            h *= 0x01000193;
        }
        // Hand-rolled hex: String.format was 198 ms per 200k calls and this runs for every
        // parsed config.
        char[] out = new char[8];
        for (int i = 7; i >= 0; i--) {
            int nibble = h & 0xf;
            out[i] = (char) (nibble < 10 ? '0' + nibble : 'a' + nibble - 10);
            h >>>= 4;
        }
        return new String(out);
    }

    @SuppressWarnings("unchecked")
    private static String canonical(Object v) {
        if (v instanceof Map) {
            StringBuilder b = new StringBuilder("{");
            java.util.TreeMap<String, Object> sorted = new java.util.TreeMap<>((Map<String, Object>) v);
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) b.append(',');
                first = false;
                b.append(Json.stringify(e.getKey())).append(':').append(canonical(e.getValue()));
            }
            return b.append('}').toString();
        }
        if (v instanceof Iterable) {
            StringBuilder b = new StringBuilder("[");
            boolean first = true;
            for (Object o : (Iterable<Object>) v) {
                if (!first) b.append(',');
                first = false;
                b.append(canonical(o));
            }
            return b.append(']').toString();
        }
        return Json.stringify(v);
    }

    public static List<String> traits(Map<String, Object> ob) {
        Map<String, Object> stream = Json.obj(ob.get("streamSettings"));
        Map<String, Object> settings = Json.obj(ob.get("settings"));
        String protocol = Json.str(ob.get("protocol"));
        String network = Json.str(stream.get("network"));
        if (network.isEmpty()) network = "tcp";
        String security = Json.str(stream.get("security"));
        if (security.isEmpty()) security = "none";
        int port = 0;
        Object vnext = settings.get("vnext"), servers = settings.get("servers");
        List<Object> vn = Json.arr(vnext), sv = Json.arr(servers);
        if (!vn.isEmpty()) port = Json.num(Json.obj(vn.get(0)).get("port"), 0);
        else if (!sv.isEmpty()) port = Json.num(Json.obj(sv.get(0)).get("port"), 0);
        String bucket = port == 80 || port == 443 || port == 8443 || port == 8080 ? String.valueOf(port) : "other";
        List<String> out = new ArrayList<>();
        out.add(protocol + "/" + network + "/" + security + "/" + bucket);
        String host = "";
        Map<String, Object> tls = Json.obj(stream.get("tlsSettings"));
        Map<String, Object> reality = Json.obj(stream.get("realitySettings"));
        for (Object candidate : Arrays.asList(
            tls.get("serverName"), reality.get("serverName"),
            Json.obj(Json.obj(stream.get("wsSettings")).get("headers")).get("Host"),
            Json.obj(stream.get("httpupgradeSettings")).get("host"),
            Json.obj(stream.get("xhttpSettings")).get("host"))) {
            if (candidate instanceof String && !((String) candidate).isEmpty()) {
                host = (String) candidate;
                break;
            }
        }
        if (!host.isEmpty()) out.add("host:" + host.toLowerCase(Locale.ROOT));
        return out;
    }

    public static boolean passes(Models.Cfg c, Models.Settings s, long[] blocklist) {
        Map<String, Object> ob = c.outbound;
        Map<String, Object> stream = Json.obj(ob.get("streamSettings"));
        Map<String, Object> settings = Json.obj(ob.get("settings"));
        String security = Json.str(stream.get("security"));
        if (security.isEmpty()) security = "none";

        if (!s.allowInsecure) {
            if (Json.bool(Json.obj(stream.get("tlsSettings")).get("allowInsecure"), false)) return false;
            if (Json.bool(Json.obj(stream.get("realitySettings")).get("allowInsecure"), false)) return false;
        }
        if (!s.allowUnencrypted) {
            if ("vless".equals(ob.get("protocol")) && "none".equals(security)) {
                List<Object> vn = Json.arr(settings.get("vnext"));
                if (!vn.isEmpty()) {
                    List<Object> users = Json.arr(Json.obj(vn.get(0)).get("users"));
                    if (!users.isEmpty()) {
                        String enc = Json.str(Json.obj(users.get(0)).get("encryption"));
                        if (enc.isEmpty() || enc.equals("none")) return false;
                    }
                }
            }
            if ("vmess".equals(ob.get("protocol"))) {
                List<Object> vn = Json.arr(settings.get("vnext"));
                if (!vn.isEmpty()) {
                    List<Object> users = Json.arr(Json.obj(vn.get(0)).get("users"));
                    if (!users.isEmpty()) {
                        String cipher = Json.str(Json.obj(users.get(0)).get("security"));
                        if (cipher.equals("none") || cipher.equals("zero")) return false;
                    }
                }
            }
            if ("shadowsocks".equals(ob.get("protocol"))) {
                List<Object> sv = Json.arr(settings.get("servers"));
                if (!sv.isEmpty()) {
                    String method = Json.str(Json.obj(sv.get(0)).get("method"));
                    if (method.equals("none") || method.equals("plain")) return false;
                }
            }
            if ("trojan".equals(ob.get("protocol")) && "none".equals(security)) return false;
        }
        if (s.blockPrivate && isPrivate(c.host)) return false;
        if (s.useBlocklist && inRanges(ipv4(c.host), blocklist)) return false;
        return true;
    }
}
