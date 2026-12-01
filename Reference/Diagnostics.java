package com.rayfinder.java;

import java.util.Map;

/** Fast offline self-checks shown by the app's Diagnostics button. No source downloads. */
public final class Diagnostics {
    private Diagnostics() {}

    private static final String VMESS =
        "vmess://eyJ2IjoiMiIsImFkZCI6ImV4YW1wbGUub3JnIiwicG9ydCI6IjQ0MyIsImlkIjoiYjgzMTM4MWQtNjMyNC00ZDUzLWFkNGYtOGNkYTQ4YjMwODExIiwiYWlkIjoiMCIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0IjoiY2RuLmV4YW1wbGUub3JnIiwicGF0aCI6Ii93cyIsInRscyI6InRscyIsInNuaSI6ImV4YW1wbGUub3JnIn0=";
    private static final String VLESS =
        "vless://id@example.com:443?security=tls&type=ws&path=%2Fchat&host=cdn.example.com&sni=sni.example.com#test";
    private static final String REALITY =
        "vless://id@example.com:443?security=reality&pbk=abc123&sid=def&sni=www.microsoft.com&type=tcp#test";
    private static final String SS = "ss://aes-256-gcm:pass@example.net:8388#test";

    public static String run(Xray.Invoker invoker, Models.Settings settings) {
        StringBuilder b = new StringBuilder();
        int passed = 0, failed = 0;

        try {
            String v = Xray.version(invoker);
            ok(b, "Xray core", v != null && !v.isEmpty(), "version " + v);
        } catch (Throwable t) {
            fail(b, "Xray core", t);
        }

        check(b, "Base64 decoder", "hello world".equals(Sources.decodeBase64("aGVsbG8gd29ybGQ=")));

        try {
            Map<String, Object> j = Json.obj(Json.parse("{\"a\":[1,true,\"x\"]}"));
            check(b, "JSON parser", Json.arr(j.get("a")).size() == 3);
        } catch (Throwable t) { fail(b, "JSON parser", t); }

        try {
            boolean guarded = false;
            StringBuilder deep = new StringBuilder();
            for (int i = 0; i < 200; i++) deep.append('[');
            deep.append('1');
            for (int i = 0; i < 200; i++) deep.append(']');
            try { Json.parse(deep.toString()); }
            catch (IllegalArgumentException e) { guarded = e.getMessage().contains("deep"); }
            check(b, "Stack-overflow guard", guarded);
        } catch (Throwable t) { fail(b, "Stack-overflow guard", t); }

        checkLinks(b, settings, "VLESS + WS/TLS", VLESS, "tlsSettings", "wsSettings");
        checkLinks(b, settings, "VMess legacy", VMESS, "wsSettings", "tlsSettings");
        checkLinks(b, settings, "REALITY", REALITY, "realitySettings");
        checkLinks(b, settings, "Shadowsocks", SS, "servers");

        try {
            check(b, "Empty source safe", Sources.extract("").isEmpty()
                && Sources.extract("\n  ").isEmpty());
        } catch (Throwable t) { fail(b, "Empty source safe", t); }

        try {
            long[] list = Safety.loadBlocklist("#\n# comment\n1.2.3.0/24\n127.0.0.0/8");
            check(b, "Blocklist parser", list.length == 4);
        } catch (Throwable t) { fail(b, "Blocklist parser", t); }

        try {
            check(b, "Private DNS guard", Safety.unsafeDns("127.0.0.1", new long[0]));
        } catch (Throwable t) { fail(b, "Private DNS guard", t); }

        int siteCount = Models.effectiveSites(settings).size();
        b.append("- Quality gates: ").append(settings.minSpeedKbps).append(" kbps minimum, ")
         .append(settings.minSitesOk).append(" of ").append(siteCount).append(" sites")
         .append(settings.requireStability ? " + stability re-check" : "").append('\n');

        if (settings.cachedBlocklist.isEmpty()) {
            b.append("- Blocklist cache: not downloaded yet (loads on first scan)\n");
        } else {
            try {
                long[] list = Safety.loadBlocklist(settings.cachedBlocklist);
                b.append("- Blocklist cache: ").append(list.length / 2).append(" ranges\n");
            } catch (Throwable t) {
                b.append("- Blocklist cache: MALFORMED (").append(t).append(")\n");
            }
        }

        // Live reachability of the two liveness targets. If a network blocks them outright,
        // every config would fail the liveness gate however good it is; seeing this here beats
        // guessing from a scan that returned nothing.
        for (String[] target : new String[][] {
                {"cp.cloudflare.com", Models.PING_URL},
                {"gstatic.com", Models.PING_URL_ALT}}) {
            try {
                java.net.HttpURLConnection c =
                    (java.net.HttpURLConnection) new java.net.URL(target[1]).openConnection();
                c.setConnectTimeout(6000);
                c.setReadTimeout(6000);
                c.setRequestProperty("User-Agent", "Mozilla/5.0");
                int code = c.getResponseCode();
                c.disconnect();
                check(b, "Reachable: " + target[0], code == 204);
            } catch (Throwable t) {
                b.append("FAIL Reachable: ").append(target[0]).append(" — ").append(t).append('\n');
            }
        }

        b.append("- Check sites: ").append(Models.effectiveSites(settings).size())
         .append(" configured, ").append(settings.minSitesOk).append(" must open\n");
        for (Models.Site site : Models.effectiveSites(settings)) {
            b.append("    ").append(site.label).append(" · ").append(site.url).append('\n');
        }

        // Count PASS/FAIL lines for the summary at the top.
        String report = b.toString();
        for (String line : report.split("\n")) {
            if (line.startsWith("PASS ")) passed++;
            else if (line.startsWith("FAIL ")) failed++;
        }
        return "Ray Finder diagnostics\n" + passed + " passed, " + failed + " failed\n\n" + report;
    }

    private static void checkLinks(StringBuilder b, Models.Settings settings, String name,
                                   String link, String... requiredKeys) {
        try {
            Models.Cfg cfg = Parser.parse(link, settings);
            if (cfg == null) { b.append("FAIL ").append(name).append(": parse returned null\n"); return; }
            Map<String, Object> stream = Json.obj(cfg.outbound.get("streamSettings"));
            Map<String, Object> st = Json.obj(cfg.outbound.get("settings"));
            for (String key : requiredKeys) {
                if (Json.obj(stream.get(key)).isEmpty() && Json.arr(st.get(key)).isEmpty()) {
                    b.append("FAIL ").append(name).append(": missing ").append(key).append('\n');
                    return;
                }
            }
            check(b, name, Safety.passes(cfg, settings, new long[0]));
        } catch (Throwable t) { fail(b, name, t); }
    }

    private static void check(StringBuilder b, String name, boolean condition) {
        if (condition) ok(b, name, true, "");
        else b.append("FAIL ").append(name).append('\n');
    }

    private static void ok(StringBuilder b, String name, boolean condition, String detail) {
        if (condition) b.append("PASS ").append(name).append(detail.isEmpty() ? "" : " — " + detail).append('\n');
        else b.append("FAIL ").append(name).append('\n');
    }

    private static void fail(StringBuilder b, String name, Throwable t) {
        b.append("FAIL ").append(name).append(" — ").append(t).append('\n');
    }
}
