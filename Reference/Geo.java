package com.rayfinder.java;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * The country a config's server sits in, for the badge on each result card.
 *
 * <p>Why this is looked up and not read from the config: the country is not in the link. A share
 * link carries a host and credentials and nothing else. The name a list gives a config is free
 * text, and measured over 41,032 real config names from four of the shipped sources, only
 * <b>2.8%</b> carried any country at all (2.7% an emoji flag, 0.1% a bare two-letter code). Read
 * the flag from the name and 97 of every 100 cards would show nothing, so the country has to come
 * from the address instead.
 *
 * <p>How it is looked up: one HTTPS GET of {@code ipinfo.io/<ip>/country}, which answers with two
 * letters. Measured: 120 distinct addresses answered correctly in 1.0 s over 8 threads, and the
 * whole real workload (46 addresses) took 0.3 s. The lookup only ever runs once per scan, over the
 * finished result list, never inside the scan loop - finding configs must not wait on this.
 *
 * <p>Two things this deliberately does not do: it never blocks the UI (callers run it off the main
 * thread and the call returns whatever it has after a fixed budget), and it never fails a scan. If
 * the service is unreachable the card simply shows no flag, which is the same as before this code
 * existed.
 */
public final class Geo {
    private Geo() {}

    /** Two letters, upper case, and nothing else - what the service must return to be believed. */
    private static final Pattern CODE = Pattern.compile("^[A-Z]{2}$");

    private static final String LOOKUP = "https://ipinfo.io/";
    private static final int TIMEOUT_MS = 3500;

    /**
     * How long a whole lookup pass may take before the caller is given what it has. The scan is
     * already finished at this point; this only bounds how long the cards wait for their flags.
     */
    private static final long PASS_BUDGET_MS = 6000;
    private static final int THREADS = 8;

    /** address -> country code. A country does not move, so entries never expire; the map is
     *  capped instead, because a long-lived install would otherwise collect every IP it ever saw. */
    private static final Map<String, String> CACHE = new ConcurrentHashMap<>();
    private static final int CACHE_LIMIT = 4000;
    /** Remembered misses, so one unreachable address is not retried on every scan. */
    private static final String UNKNOWN = "";

    /**
     * Country code for one config's server, or "" when it could not be determined. Cheap to call
     * repeatedly: the answer is cached per address.
     */
    public static String country(Models.Cfg cfg) {
        if (cfg == null) return "";
        String host = cfg.host == null ? "" : cfg.host.trim();
        if (host.isEmpty()) return "";

        String cached = CACHE.get(host);
        if (cached != null) return cached;

        // The service takes an IP address, not a hostname (measured: a hostname returns HTTP
        // 404 "Wrong ip"). 68.5% of real configs already are an IPv4 literal; the rest are
        // resolved first, through the same DNS path the safety check uses, so a hostname costs
        // no extra lookup beyond what the scan already did.
        //
        // An IPv6 literal is passed straight through. It used to fall into the resolve branch,
        // Safety.ipv4() returned null for it, and the config was cached as "unknown" - so every
        // IPv6 config was guaranteed to have no flag. Measured on 43,106 real configs: 93 hosts
        // (0.2%) are IPv6 literals, and the service answers them fine (checked directly).
        String address = host;
        if (isIpv4(host)) {
            // already an address
        } else if (isIpv6(host)) {
            // already an address, in the form the parser leaves it: no brackets
        } else {
            Integer ip = Safety.ipv4(host);
            if (ip == null) { remember(host, UNKNOWN); return UNKNOWN; }
            address = ipToString(ip);
        }

        String code = fetch(address);
        if (code == null) return UNKNOWN;   // could not ask: do not remember, do not guess
        remember(host, code);
        return code;
    }

    /** One lookup, with the answer validated. Any failure is "unknown", never an exception. */
    private static String fetch(String address) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(LOOKUP + address + "/country").openConnection();
            c.setConnectTimeout(TIMEOUT_MS);
            c.setReadTimeout(TIMEOUT_MS);
            c.setRequestProperty("User-Agent", "RayFinder");
            // A private or reserved address is answered with HTTP 400 and a JSON body explaining
            // that it is a bogon. Reading the body of a non-200 would only parse that error.
            if (c.getResponseCode() != 200) return UNKNOWN;
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[64];
            try (InputStream in = c.getInputStream()) {
                int n;
                // A country code is 2 bytes plus a newline. Anything longer is not that.
                while (out.size() < 16 && (n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            String body = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            return CODE.matcher(body).matches() ? body : UNKNOWN;
        } catch (Throwable t) {
            // A timeout or a blocked network is NOT the same answer as "this address has no
            // country". Caching it would blank the flag for that server for the rest of the
            // session, so a transient outage (or a network where the service is unreachable)
            // would leave flags permanently missing after one bad pass. Returned un-cached, the
            // next scan simply tries again.
            return null;
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static void remember(String host, String code) {
        // null means "could not ask", which is not an answer worth keeping.
        if (code == null) return;
        if (CACHE.size() > CACHE_LIMIT) CACHE.clear();
        CACHE.put(host, code);
    }

    /** Fills in `country` for every config that does not have one yet. Never throws. */
    public static void fill(List<Models.Cfg> configs) {
        if (configs == null || configs.isEmpty()) return;
        List<Models.Cfg> todo = new ArrayList<>();
        for (Models.Cfg c : configs) {
            if (c == null || c.country == null || c.country.isEmpty()) todo.add(c);
        }
        if (todo.isEmpty()) return;

        ExecutorService pool = Executors.newFixedThreadPool(THREADS, r -> {
            Thread t = new Thread(r, "rayfinder-geo");
            t.setDaemon(true);
            return t;
        });
        try {
            List<Future<?>> jobs = new ArrayList<>(todo.size());
            for (Models.Cfg c : todo) {
                jobs.add(pool.submit(() -> { c.country = country(c); return null; }));
            }
            // A fixed budget for the pass as a whole: whatever is not done by then is left blank
            // and picked up on a later scan, rather than making the user wait on a slow service.
            long deadline = System.currentTimeMillis() + PASS_BUDGET_MS;
            for (Future<?> f : jobs) {
                long left = deadline - System.currentTimeMillis();
                if (left <= 0) break;
                try { f.get(left, TimeUnit.MILLISECONDS); } catch (Exception ignored) { }
            }
        } catch (Throwable ignored) {
            // A geo lookup must never be able to break a scan result.
        } finally {
            pool.shutdownNow();
        }
    }

    /**
     * The badge text: the country's flag followed by its two-letter code.
     *
     * <p>The code is shown alongside the flag on purpose. Emoji flags are missing from the system
     * font on some Android builds, where they render as two plain letters or as boxes; printing
     * the code means the badge is always readable, and it costs one space.
     */
    public static String badge(String code) {
        if (code == null || !CODE.matcher(code.trim()).matches()) return "";
        String cc = code.trim();
        return flag(cc) + " " + cc;
    }

    /** Whether this is a usable two-letter country code. */
    static boolean isCountryCode(String code) {
        return code != null && CODE.matcher(code).matches();
    }

    /** The flag emoji for a two-letter code: each letter becomes its regional indicator symbol. */
    static String flag(String code) {
        if (code == null || !CODE.matcher(code).matches()) return "";
        int a = 0x1F1E6; // REGIONAL INDICATOR SYMBOL LETTER A
        char[] out = new char[4];
        char[] first = Character.toChars(a + (code.charAt(0) - 'A'));
        char[] second = Character.toChars(a + (code.charAt(1) - 'A'));
        out[0] = first[0]; out[1] = first[1];
        out[2] = second[0]; out[3] = second[1];
        return new String(out);
    }

    /**
     * An IPv6 literal: anything with a colon that is only hex digits, colons and an optional
     * dotted tail. The parser hands these over without brackets, e.g. `2a01:4f8:1c18::1`.
     */
    static boolean isIpv6(String host) {
        if (host == null || host.indexOf(':') < 0 || host.length() > 45) return false;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    /** A dotted-quad and nothing else - the same shape the safety check treats as an address. */
    static boolean isIpv4(String host) {
        if (host == null || host.isEmpty()) return false;
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            for (int i = 0; i < part.length(); i++) if (!Character.isDigit(part.charAt(i))) return false;
            if (Integer.parseInt(part) > 255) return false;
        }
        return true;
    }

    /** Inverse of {@link Safety#ipv4(String)}, so the service is asked about a real address. */
    static String ipToString(int ip) {
        return ((ip >>> 24) & 0xff) + "." + ((ip >>> 16) & 0xff) + "."
            + ((ip >>> 8) & 0xff) + "." + (ip & 0xff);
    }

    /** Exposed for the core tests: the cache is global, so tests need a way to start clean. */
    static void clearCache() { CACHE.clear(); }
}
