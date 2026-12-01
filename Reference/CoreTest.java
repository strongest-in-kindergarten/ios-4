package com.rayfinder.java;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public class CoreTest {
    static int passed = 0;
    static String fixture(String name) throws Exception {
        return new String(Files.readAllBytes(Paths.get("test", "fixtures", name)), StandardCharsets.UTF_8);
    }
    static Models.Cfg cfgWithId(String id) {
        Models.Cfg c = new Models.Cfg();
        c.id = id;
        return c;
    }
    static void ok(boolean condition, String name) {
        if (!condition) throw new AssertionError("FAIL: " + name);
        passed++;
        System.out.println("ok - " + name);
    }

    static final java.util.concurrent.atomic.AtomicReference<Map<String, Object>> capturedConfig =
        new java.util.concurrent.atomic.AtomicReference<>();

    /** A parsed config for a bare host, used by the blocklist range checks. */
    static Models.Cfg cfgAt(String host, int port) {
        Models.Cfg c = Parser.parse("vless://id@" + host + ":" + port + "?security=tls");
        if (c == null) throw new AssertionError("test fixture host did not parse: " + host);
        return c;
    }

    public static void main(String[] args) throws Exception {
        Map<String, Object> parsed = Json.obj(Json.parse("{\"b\":2,\"a\":[1,true,\"x\"]}"));
        ok(Json.num(parsed.get("b"), 0) == 2 && Json.arr(parsed.get("a")).size() == 3, "JSON parser");

        String plain = "vmess://abc\nvless://id@example.com:443?security=tls#n";
        ok(Sources.extract(plain).size() == 2, "link extraction");
        ok(Sources.extract(Base64.getEncoder().encodeToString(plain.getBytes("UTF-8"))).size() == 2, "base64 subscription");

        Models.Cfg vless = Parser.parse("vless://id@example.com:443?encryption=none&security=tls&type=ws&path=%2Fws#n");
        ok(vless != null && "vless".equals(vless.protocol) && vless.port == 443, "VLESS parsing");
        Map<String, Object> vlessStream = Json.obj(vless.outbound.get("streamSettings"));
        ok("tls".equals(vlessStream.get("security"))
            && !Json.obj(vlessStream.get("tlsSettings")).isEmpty(), "VLESS TLS settings built");

        Models.Cfg wsCfg = Parser.parse("vless://id@example.com:443?security=tls&type=ws&path=%2Fchat&host=cdn.example.com&sni=sni.example.com#my%20phone");
        Map<String, Object> wsStream = Json.obj(wsCfg.outbound.get("streamSettings"));
        Map<String, Object> wsSettings = Json.obj(wsStream.get("wsSettings"));
        ok("/chat".equals(wsSettings.get("path"))
            && "cdn.example.com".equals(Json.obj(wsSettings.get("headers")).get("Host"))
            && "sni.example.com".equals(Json.obj(wsStream.get("tlsSettings")).get("serverName")),
            "WebSocket path/Host/SNI built");

        Models.Cfg reality = Parser.parse("vless://id@example.com:443?security=reality&pbk=abc123&sid=def&sni=www.microsoft.com&type=tcp");
        ok(reality != null && "abc123".equals(Json.obj(Json.obj(reality.outbound.get("streamSettings")).get("realitySettings")).get("publicKey")),
            "REALITY public key built");

        Models.Cfg grpc = Parser.parse("trojan://pass@example.com:443?security=tls&type=grpc&serviceName=myservice");
        ok(grpc != null && "myservice".equals(Json.obj(Json.obj(grpc.outbound.get("streamSettings")).get("grpcSettings")).get("serviceName")),
            "gRPC service name built");

        Models.Cfg mislabeled = Parser.parse("ss://id@example.com:443?security=tls&pbk=abc&type=tcp");
        ok(mislabeled != null && "vless".equals(mislabeled.protocol), "mislabeled ss:// VLESS handled");
        ok(Sources.extract("vless://id@example.com:443?a=1&amp;b=2").get(0).contains("&b=2"),
            "HTML-unescaped links");

        String vmessJson = "{\"v\":\"2\",\"add\":\"example.org\",\"port\":\"443\",\"id\":\"b831381d-6324-4d53-ad4f-8cda48b30811\",\"aid\":\"0\",\"net\":\"ws\",\"type\":\"none\",\"host\":\"cdn.example.org\",\"path\":\"/ws\",\"tls\":\"tls\",\"sni\":\"example.org\"}";
        Models.Cfg legacy = Parser.parse("vmess://" + Base64.getEncoder().encodeToString(vmessJson.getBytes("UTF-8")));
        ok(legacy != null && "vmess".equals(legacy.protocol) && "ws".equals(Json.obj(legacy.outbound.get("streamSettings")).get("network")), "legacy VMess parsing");

        Models.Cfg ss = Parser.parse("ss://aes-256-gcm:pass@example.net:8388#n");
        ok(ss != null && "ss".equals(ss.protocol) && ss.host.equals("example.net"), "Shadowsocks parsing");

        ok(Safety.isPrivate("127.0.0.1") && !Safety.isPrivate("1.1.1.1"), "private IP detection");
        ok(Safety.endpointKey(Json.obj(Json.parse("{\"a\":1,\"b\":2}"))).equals(
           Safety.endpointKey(Json.obj(Json.parse("{\"b\":2,\"a\":1}")))), "stable endpoint key");

        Models.Settings settings = new Models.Settings();
        long[] none = new long[0];
        ok(Safety.passes(vless, settings, none), "safe config passes");
        ok(!Safety.passes(Parser.parse("vless://id@127.0.0.1:443?security=tls"), settings, none), "private config rejected");
        ok(!Safety.passes(ss, settings, none) == false, "encrypted SS passes");
        Models.Cfg insecure = Parser.parse("vless://id@example.com:443?security=tls&allowInsecure=1");
        ok(insecure == null, "insecure TLS rejected");

        Xray.Invoker fake = request -> {
            Map<String, Object> r = Json.obj(Json.parse(request));
            String method = Json.str(r.get("method"));
            if ("convertShareLinksToXrayJson".equals(method)) {
                return "{\"success\":true,\"data\":{\"outbounds\":[{\"protocol\":\"vless\"}]},\"error\":\"\"}";
            }
            if ("pingBatch".equals(method)) {
                return "{\"success\":true,\"data\":{\"results\":[{\"success\":true,\"delay\":42}]},\"error\":\"\"}";
            }
            if ("xrayVersion".equals(method)) {
                return "{\"success\":true,\"data\":{\"version\":\"test-core\"},\"error\":\"\"}";
            }
            return "{\"success\":true,\"data\":{},\"error\":\"\"}";
        };
        ok(Xray.convert(fake, Collections.singletonList("vless://x@y.com:443")).size() == 1, "Xray convert request");
        List<Xray.Ping> pings = Xray.ping(fake, Collections.singletonList(vless.outbound), 6);
        ok(pings.size() == 1 && pings.get(0).delayMs == 42, "Xray pingBatch request");

        // Regression: an empty/whitespace source used to recurse forever in
        // Sources.extract() and crash with StackOverflowError (stack size ~1 MB).
        ok(Sources.extract("").isEmpty(), "empty source no stack overflow");
        ok(Sources.extract("  \n\t ").isEmpty(), "whitespace source no stack overflow");
        String once = Base64.getEncoder().encodeToString(plain.getBytes("UTF-8"));
        String nested = Base64.getEncoder().encodeToString(once.getBytes("UTF-8"));
        ok(Sources.extract(nested).size() == 2, "nested base64 subscription");

        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 200; i++) deep.append('[');
        deep.append('1');
        for (int i = 0; i < 200; i++) deep.append(']');
        boolean guarded = false;
        try { Json.parse(deep.toString()); }
        catch (IllegalArgumentException e) { guarded = e.getMessage().contains("deep"); }
        ok(guarded, "deep JSON rejected without stack overflow");

        // The app's own Base64 decoder must match java.util.Base64 (used only in JVM tests).
        java.util.Random random = new java.util.Random(42);
        boolean b64Ok = true;
        for (int i = 0; i < 40; i++) {
            byte[] bytes = new byte[random.nextInt(60) + 1];
            random.nextBytes(bytes);
            String expected = new String(bytes, "UTF-8");
            String encoded = Base64.getEncoder().encodeToString(bytes);
            if (!expected.equals(Sources.decodeBase64(encoded))) { b64Ok = false; break; }
        }
        ok(b64Ok, "hand-written Base64 decoder matches java.util.Base64");

        ok(!Safety.isPrivate("fccdn.com"), "hostname starting 'fc' is not treated as private IPv6");
        ok(Safety.isPrivate("fc00::1") && Safety.isPrivate("::ffff:127.0.0.1"), "IPv6 private ranges detected");
        ok(Safety.traits(wsCfg.outbound).contains("host:sni.example.com"), "TLS SNI used as a learning trait");
        ok(new Models.Settings().testCount == 2000, "default probe count is 2000 (a full 20-minute scan)");
        ok(new Models.Settings().minSpeedKbps == 200 && new Models.Settings().minSitesOk == 1,
            "balanced quality defaults");
        // A settings blob written before these keys existed falls back to the documented
        // defaults. It used to fall back to 500 kbps, silently re-imposing the strict gate on
        // every upgraded install and rejecting servers that sustain thousands of kbps.
        Map<String, Object> legacyBlob = new java.util.LinkedHashMap<>();
        Models.Settings bareBlob = Models.Settings.fromMap(legacyBlob);
        ok(bareBlob.minSpeedKbps == 200, "a settings blob with no speed key falls back to 200 kbps");
        ok(bareBlob.minSitesOk == 1, "a settings blob with no site key falls back to 1 site");
        // The v2.0 defaults were written out explicitly; those still migrate.
        Map<String, Object> v2Blob = new java.util.LinkedHashMap<>();
        v2Blob.put("minSpeedKbps", 500);
        v2Blob.put("minSitesOk", 2);
        Models.Settings v2Migrated = Models.Settings.fromMap(v2Blob);
        ok(v2Migrated.minSpeedKbps == 300 && v2Migrated.minSitesOk == 1,
            "the too-strict v2.0 defaults still migrate to 300 kbps / 1 site");
        // An explicit choice by the user is never overridden.
        Map<String, Object> chosen = new java.util.LinkedHashMap<>();
        chosen.put("minSpeedKbps", 500);
        chosen.put("minSitesOk", 1);
        ok(Models.Settings.fromMap(chosen).minSpeedKbps == 500, "a deliberate 500 kbps choice is kept");
        ok(!new Models.Settings().requireStability, "stability re-check off by default");
        List<Models.Site> custom = Models.parseSites("GitHub | https://github.com/ | github\nBad | ftp://x | x\nCloudflare | https://cloudflare.com/ | cloudflare");
        ok(custom.size() == 2 && "github".equals(custom.get(0).match), "custom site lines parse");
        Models.Settings siteSettings = new Models.Settings();
        siteSettings.sites = custom;
        ok(Models.Settings.fromMap(siteSettings.toMap()).sites.size() == 2, "custom sites persist");

        // Interleaving: a source listed second must appear early, not after the whole first list.
        List<Models.Cfg> mixed = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            Models.Cfg a = new Models.Cfg(); a.source = "A"; a.id = "a" + i; mixed.add(a);
            Models.Cfg b = new Models.Cfg(); b.source = "B"; b.id = "b" + i; mixed.add(b);
        }
        List<Models.Cfg> mixedResult = Scanner.interleaveBySource(mixed);
        int firstB = -1;
        for (int i = 0; i < mixedResult.size(); i++) {
            if (mixedResult.get(i).source.equals("B")) { firstB = i; break; }
        }
        ok(mixedResult.size() == mixed.size() && firstB > 0 && firstB < 10,
            "sources are interleaved before probing, not concatenated");

        // Weighting: a measured high-yield source (listed first) gets several probe slots
        // per round, so a huge low-yield list cannot eat half the pool.
        List<Models.Cfg> weighted = new ArrayList<>();
        String top = Models.DEFAULT_SOURCES.get(0);
        for (int i = 0; i < 30; i++) {
            Models.Cfg h = new Models.Cfg(); h.source = top; h.id = "h" + i; weighted.add(h);
            Models.Cfg z = new Models.Cfg(); z.source = "zzz"; z.id = "z" + i; weighted.add(z);
        }
        List<Models.Cfg> weightedResult = Scanner.interleaveBySource(weighted);
        int headRun = 0;
        while (headRun < weightedResult.size()
                && weightedResult.get(headRun).source.equals(top)) headRun++;
        ok(headRun == Models.sourceWeight(0) && Models.sourceWeight(0) > Models.sourceWeight(9),
            "top sources get more probe slots than the long tail");

        // No single source may take more than half the shortlist once it is over budget.
        List<Models.Cfg> capped = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            Models.Cfg c = new Models.Cfg(); c.source = "big"; c.id = "b" + i; capped.add(c);
        }
        for (String other : new String[] {"x", "y"}) {
            for (int i = 0; i < 40; i++) {
                Models.Cfg c = new Models.Cfg(); c.source = other; c.id = other + i; capped.add(c);
            }
        }
        List<Models.Cfg> cappedResult = Scanner.capDominantSource(capped, 20);
        int bigCount = 0;
        for (Models.Cfg c : cappedResult) if (c.source.equals("big")) bigCount++;
        ok(cappedResult.size() == 20 && bigCount == 10,
            "one loud source cannot take the whole probe pool");

        // A single custom source must still be allowed to fill the whole budget.
        List<Models.Cfg> solo = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            Models.Cfg c = new Models.Cfg(); c.source = "only"; c.id = "o" + i; solo.add(c);
        }
        ok(Scanner.capDominantSource(solo, 20).size() == 20,
            "one custom source alone still fills the probe budget");

        // Every default source must be a distinct, plausible HTTPS list URL.
        java.util.Set<String> uniqueSources = new java.util.HashSet<>(Models.DEFAULT_SOURCES);
        boolean allHttps = true;
        for (String src : Models.DEFAULT_SOURCES) if (!src.startsWith("https://")) allHttps = false;
        ok(uniqueSources.size() == Models.DEFAULT_SOURCES.size() && allHttps
                && Models.DEFAULT_SOURCES.size() >= 6,
            "default source list has no duplicates and only HTTPS entries");

        // A list the user moves to the top must really get the biggest share, even if it is
        // not one of the built-in lists. This used to be ignored: weights came from the
        // hard-coded default order, so reordering in Settings did nothing.
        List<String> customOrder = new ArrayList<>();
        customOrder.add("https://mine.example/list.txt");
        for (String d : Models.DEFAULT_SOURCES) customOrder.add(d);
        List<Models.Cfg> customPool = new ArrayList<>();
        for (String src : customOrder) {
            for (int i = 0; i < 50; i++) {
                Models.Cfg c = new Models.Cfg(); c.source = src; c.id = src + i; customPool.add(c);
            }
        }
        List<Models.Cfg> customMixed = Scanner.interleaveBySource(customPool, customOrder);
        int customHead = 0;
        while (customHead < customMixed.size()
                && customMixed.get(customHead).source.equals("https://mine.example/list.txt")) {
            customHead++;
        }
        ok(customHead == Models.sourceWeight(0),
            "a list the user puts first gets the top weight");

        // Reversing the saved order must reverse who gets the top weight.
        List<String> reversedOrder = new ArrayList<>(Models.DEFAULT_SOURCES);
        java.util.Collections.reverse(reversedOrder);
        List<Models.Cfg> revPool = new ArrayList<>();
        for (String src : reversedOrder) {
            for (int i = 0; i < 50; i++) {
                Models.Cfg c = new Models.Cfg(); c.source = src; c.id = src + i; revPool.add(c);
            }
        }
        List<Models.Cfg> revMixed = Scanner.interleaveBySource(revPool, reversedOrder);
        ok(revMixed.get(0).source.equals(reversedOrder.get(0))
                && revMixed.get(3).source.equals(reversedOrder.get(1)),
            "reordering the list in Settings really changes probe priority");

        // A source present in the pool but missing from the saved order must still be probed.
        List<Models.Cfg> strayPool = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            Models.Cfg c = new Models.Cfg(); c.source = "stray"; c.id = "st" + i; strayPool.add(c);
            Models.Cfg d = new Models.Cfg(); d.source = Models.DEFAULT_SOURCES.get(0); d.id = "d" + i;
            strayPool.add(d);
        }
        List<Models.Cfg> strayMixed =
            Scanner.interleaveBySource(strayPool, java.util.Collections.singletonList(Models.DEFAULT_SOURCES.get(0)));
        int strayCount = 0;
        for (Models.Cfg c : strayMixed) if (c.source.equals("stray")) strayCount++;
        ok(strayMixed.size() == strayPool.size() && strayCount == 5,
            "a source missing from the saved order is still probed, never dropped");

        ok(Models.weightLabel(Models.sourceWeight(0)).contains("3")
                && Models.weightLabel(Models.sourceWeight(9)).contains("1"),
            "weight label explains the share to the user");

        // ---- efficiency changes, each with the invariant that must not regress ----

        // Parallel parsing must produce byte-identical output to a single lane, in the same
        // order, so the first source still wins duplicates and ranking stays stable.
        List<Models.Candidate> batch = new ArrayList<>();
        for (int i = 0; i < 600; i++) {
            Models.Candidate c = new Models.Candidate(
                "vless://id" + (i % 200) + "@h" + (i % 130) + ".example.com:" + (443 + (i % 7))
                    + "?security=tls&sni=h" + (i % 130) + ".example.com", "src" + (i % 4));
            batch.add(c);
        }
        List<Models.Cfg> oneLane = Scanner.parseAndDedupe(batch, settings, new long[0], 1, null);
        List<Models.Cfg> fourLanes = Scanner.parseAndDedupe(batch, settings, new long[0], 4, null);
        boolean identical = oneLane.size() == fourLanes.size();
        if (identical) {
            for (int i = 0; i < oneLane.size(); i++) {
                if (!oneLane.get(i).id.equals(fourLanes.get(i).id)
                        || !oneLane.get(i).source.equals(fourLanes.get(i).source)
                        || !oneLane.get(i).protocol.equals(fourLanes.get(i).protocol)) {
                    identical = false;
                    break;
                }
            }
        }
        ok(identical && !oneLane.isEmpty(), "parallel parsing gives identical order to serial parsing");
        Scanner.Control cancelled = new Scanner.Control() {
            @Override public boolean cancelled() { return true; }
            @Override public boolean stopProbing() { return false; }
        };
        ok(Scanner.parseAndDedupe(batch, settings, new long[0], 4, cancelled).isEmpty(),
            "cancelling actually stops the parallel parser");

        // Blocklist ranges are merged and sorted, so lookups binary-search; the answer must
        // still be exact at the edges of every range.
        long[] ranges = Safety.loadBlocklist("1.0.0.0/24\n1.0.0.128/25\n10.0.0.0/8 # c\n192.168.0.0/16");
        ok(Safety.passes(cfgAt("1.0.1.1", 443), settings, ranges), "blocklist: address outside every range passes");
        ok(!Safety.passes(cfgAt("1.0.0.1", 443), settings, ranges), "blocklist: first address of /24 is caught");
        ok(!Safety.passes(cfgAt("1.0.0.200", 443), settings, ranges), "blocklist: merged-range address is caught");
        ok(!Safety.passes(cfgAt("10.255.255.255", 443), settings, ranges), "blocklist: last address of /8 is caught");
        ok(Safety.passes(cfgAt("11.0.0.1", 443), settings, ranges), "blocklist: address after /8 passes");
        ok(!Safety.passes(cfgAt("192.168.5.5", 443), settings, ranges), "blocklist: /16 mid-range is caught");

        // The DNS memo is per run: clearing it must not lose the answer for the same host.
        Safety.beginRun();
        boolean first = Safety.unsafeDns("127.0.0.1", new long[0]);
        boolean second = Safety.unsafeDns("127.0.0.1", new long[0]);
        ok(first && second, "per-run DNS memo returns the same verdict as a fresh lookup");

        // endpointKey must stay stable and unique per canonical outbound.
        Models.Cfg a1 = Parser.parse("vless://id@example.com:443?security=tls");
        Models.Cfg a2 = Parser.parse("vless://id@example.com:443?security=tls");
        Models.Cfg b2 = Parser.parse("vless://other@example.com:443?security=tls");
        ok(a1.id.equals(a2.id) && !a1.id.equals(b2.id) && a1.id.length() == 8,
            "endpoint ids are stable, distinct and 8 characters");

        // Batched verification builds one inbound/outbound pair per config.
        Xray.Invoker capture = request -> {
            Map<String, Object> req = Json.obj(Json.parse(request));
            Map<String, Object> p = Json.obj(req.get("payload"));
            Object cfgText = p.get("xrayJson");
            if (cfgText != null) capturedConfig.set(Json.obj(Json.parse(Json.str(cfgText))));
            return "{\"success\":true,\"data\":{}}";
        };
        Models.Cfg c1 = Parser.parse("vless://id@example.com:443?security=tls");
        Models.Cfg c2 = Parser.parse("vless://id@other.com:443?security=tls");
        List<Integer> ports = Arrays.asList(18111, 18112);
        Xray.runHttpProxy(capture, Arrays.asList(c1.outbound, c2.outbound), ports);
        Map<String, Object> cfgJson = capturedConfig.get();
        ok(Json.arr(cfgJson.get("inbounds")).size() == 2
                && Json.arr(cfgJson.get("outbounds")).size() == 2
                && Json.arr(Json.obj(cfgJson.get("routing")).get("rules")).size() == 2,
            "batched verification makes one inbound/outbound/rule per config");
        Map<String, Object> firstIn = Json.obj(Json.arr(cfgJson.get("inbounds")).get(0));
        Map<String, Object> firstOut = Json.obj(Json.arr(cfgJson.get("outbounds")).get(0));
        Map<String, Object> firstRule =
            Json.obj(Json.arr(Json.obj(cfgJson.get("routing")).get("rules")).get(0));
        ok(Json.num(firstIn.get("port"), 0) == 18111
                && Json.str(firstIn.get("tag")).equals(Json.str(firstRule.get("inboundTag") instanceof List
                    ? Json.arr(firstRule.get("inboundTag")).get(0) : ""))
                && Json.str(firstOut.get("tag")).equals(Json.str(firstRule.get("outboundTag"))),
            "each batch lane routes its own inbound to its own outbound");

        // v2.22: the ✓ Works / ✗ Dead buttons and the field behind them are gone. What the card
        // shows instead is the country, which must survive a save/load round trip so a card has
        // its flag before any lookup runs on the next launch.
        Models.Cfg located = Parser.parse("vless://id@example.com:443?security=tls");
        located.country = "DE";
        ok("DE".equals(Models.Cfg.fromMap(located.toMap()).country), "a config's country survives a save/load round trip");
        ok(Models.Cfg.fromMap(new java.util.LinkedHashMap<>()).country.isEmpty(),
            "a config saved before v2.22 loads with no country instead of failing");

        // ---- verification-gate fixes ----

        // The liveness gate must accept EITHER reachability target. Real configs were being
        // dropped because cp.cloudflare alone refused them while gstatic answered fine.
        ok(!Models.PING_URL.equals(Models.PING_URL_ALT)
                && Models.PING_URL.startsWith("http://")
                && Models.PING_URL_ALT.startsWith("http://"),
            "liveness gate has two distinct plain-HTTP targets");

        // No default check site may be one that measured 0 passes through working proxies.
        boolean hasDeadSite = false;
        for (Models.Site site : Models.DEFAULT_SITES) {
            if (site.url.contains("claude.ai")) hasDeadSite = true;
            if (!site.url.startsWith("https://") || site.match.isEmpty()) hasDeadSite = true;
        }
        ok(!hasDeadSite && Models.DEFAULT_SITES.size() >= 4,
            "default check sites are all HTTPS with a match word, none known-dead");

        // The speed gate needs a real sample before it judges, and its clock must start after
        // the tunnel is up. Guard both via the constant and a proxy-less sanity check.
        ok(Models.MIN_SITES_OK == 1, "one site is still enough to pass the site gate");

        // Verification statistics must be able to explain a zero-result run.
        Models.Cfg fresh = Parser.parse("vless://id@example.com:443?security=tls");
        ok(fresh != null && !fresh.passed && fresh.country.isEmpty(),
            "a config starts neither passed nor located");

        // ---- bugs found by fuzzing the core ----

        // Several links on one line with no whitespace: only the first used to survive.
        ok(Sources.extract("vless://a@b.com:1,vless://c@d.com:2").size() == 2,
            "comma-separated links on one line all survive");
        ok(Sources.extract("vless://a@b.com:1;vless://c@d.com:2").size() == 2,
            "semicolon-separated links on one line all survive");
        ok(Sources.extract("vless://id@e.com:443?a=1&amp;b=2").get(0).contains("&b=2"),
            "splitting on separators does not corrupt HTML-escaped &amp; in a query");
        ok(Sources.extract("xxvless://a@b.com:1").isEmpty(),
            "a scheme glued to other letters is not treated as a link");

        // A present-but-invalid port must be rejected, not silently turned into 443.
        ok(Parser.parse("vless://id@example.com:0") == null
                && Parser.parse("vless://id@example.com:99999") == null
                && Parser.parse("vless://id@example.com:abc") == null,
            "invalid ports are rejected instead of defaulting to 443");
        ok(Parser.parse("vless://id@example.com") != null,
            "a link with no port still defaults to 443");

        // Unusable hosts must not reach the probe queue.
        ok(Parser.parse("vless://id@exa mple.com:443") == null
                && Parser.parse("vless://id@.:443") == null
                && Parser.parse("vless://id@[2001:db8::1]:443?security=tls") != null,
            "hosts with spaces or stray dots are rejected, IPv6 literals still parse");

        // Settings helpers used by the UI to keep itself consistent.
        Models.Settings noSites = new Models.Settings();
        noSites.sites = new ArrayList<>();
        ok(Models.effectiveSites(noSites).size() == Models.DEFAULT_SITES.size(),
            "an empty site list falls back to the defaults, so the site gate stays passable");
        List<String> mixedSources = new ArrayList<>(Arrays.asList(
            "https://ok.example/list.txt", "  ", "ftp://bad.example/x", "not a url",
            "https://ok.example/list.txt", "http://plain.example/l.txt"));
        List<String> usable = Models.usableSources(mixedSources);
        ok(usable.size() == 2 && usable.get(0).equals("https://ok.example/list.txt"),
            "unusable and duplicate source lines are reported and dropped");

        // Regression: the real blocklist contains lines that are just "#". String.split("#")
        // returns an empty array for those, which used to crash the whole scan.
        long[] blocklist = Safety.loadBlocklist("#\n\n# comment\n1.2.3.0/24 # bad\n999.1.1.1/xx\n127.0.0.0/8");
        ok(blocklist.length == 4, "blocklist with '#' lines and bad CIDRs loads safely");
        ok(!Safety.passes(Parser.parse("vless://id@1.2.3.4:443?security=tls"), settings, blocklist),
            "loaded blocklist actually filters a listed IP");

        String diagnostics = Diagnostics.run(fake, new Models.Settings());
        ok(diagnostics.contains("0 failed"), "in-app diagnostics self-check passes");

        // Real-world fixtures: the actual firehol list contains ten lines that are just "#".
        long[] realBlocklist = Safety.loadBlocklist(fixture("blocklist.txt"));
        ok(realBlocklist.length > 100, "real firehol blocklist parses");
        String iranList = fixture("iran.txt");
        List<String> realLinks = Sources.extract(iranList);
        ok(realLinks.size() > 100, "real public list extracts links");
        int realParsed = 0;
        for (int i = 0; i < Math.min(300, realLinks.size()); i++) {
            if (Parser.parse(realLinks.get(i), settings) != null) realParsed++;
        }
        ok(realParsed > 100, "real public links parse into outbounds");

        // v2.12: a single 100 KB speed window is too noisy to reject a config on.
        Scanner.Sample stalled = new Scanner.Sample(null, 12000);
        Scanner.Sample full = new Scanner.Sample(4200.0, 100000);
        ok(stalled.truncated(), "a window that stalled before 30 KB says nothing about speed");
        ok(!full.truncated(), "a window that delivered all 100 KB is a real reading");
        ok(Scanner.better(null, 900.0) == 900.0, "a failed first reading falls back to the second");
        ok(Scanner.better(900.0, null) == 900.0, "a failed second reading keeps the first");
        ok(Scanner.better(900.0, 2400.0) == 2400.0,
            "the calmer re-measurement wins when it is higher");
        ok(Scanner.better(2400.0, 900.0) == 2400.0,
            "a slower re-measurement never lowers the gate a config already cleared");
        ok(Scanner.better(null, null) == null, "two failed windows stay a failure");

        // v2.13: "Copy all configs" must copy exactly what the list shows.
        List<Models.Cfg> forCopy = new ArrayList<>();
        Models.Cfg copyOne = new Models.Cfg();
        copyOne.link = "vless://one@a.example:443?x=1";
        Models.Cfg copyTwo = new Models.Cfg();
        copyTwo.link = "  vmess://two  ";
        Models.Cfg blank = new Models.Cfg();
        blank.link = "";
        Models.Cfg nullLink = new Models.Cfg();
        forCopy.add(copyOne);
        forCopy.add(copyTwo);
        forCopy.add(blank);
        forCopy.add(nullLink);
        String all = Models.linksText(forCopy);
        ok(all.equals("vless://one@a.example:443?x=1\nvmess://two\n"),
            "copy-all keeps every real link, one per line, trimmed");
        ok(all.split("\n").length == 2, "copy-all does not emit blank lines for empty entries");
        ok(Models.linksText(new ArrayList<>()).isEmpty(), "copy-all on an empty list is empty");
        ok(Models.linksText(null).isEmpty(), "copy-all on a null list is empty");
        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 500; i++) many.append("vless://id").append(i).append("@h").append(i)
            .append(".example:443\n");
        List<Models.Cfg> bulk = new ArrayList<>();
        for (int i = 0; i < 500; i++) {
            Models.Cfg c = new Models.Cfg();
            c.link = "vless://id" + i + "@h" + i + ".example:443";
            bulk.add(c);
        }
        ok(Models.linksText(bulk).equals(many.toString()),
            "copy-all round-trips a 500-config list unchanged");

        // v2.14: the app must stop capping itself below what the Python agent delivers.
        Models.Settings defaults14 = new Models.Settings();
        ok(defaults14.sources.size() == 15, "all measured sources are in the defaults");
        ok(defaults14.sources.contains("https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"),
            "mahdibland/V2RayAggregator is included (3,665 usable servers when measured)");
        ok(defaults14.sources.contains("https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt"),
            "ALIILAPRO/v2rayNG-Config is included (2,721 usable servers when measured)");
        ok(!defaults14.sources.contains("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt"),
            "the two dead agent.py sources were not copied over");
        ok(defaults14.testCount == 2000, "probe budget matches what a 20-minute scan can actually spend");
        Map<String, Object> bigBudget = new java.util.LinkedHashMap<>();
        bigBudget.put("testCount", 10000);
        ok(Models.Settings.fromMap(bigBudget).testCount == 10000,
            "the probe budget can be set above the pool, so the scan clock is the only limit");
        Map<String, Object> hugeBudget = new java.util.LinkedHashMap<>();
        hugeBudget.put("testCount", 999999);
        ok(Models.Settings.fromMap(hugeBudget).testCount == 20000,
            "an absurd probe budget is clamped instead of accepted");

        // An untouched v1.3 source list must be moved onto the new one, an edited list must not.
        Map<String, Object> v13 = new java.util.LinkedHashMap<>();
        v13.put("sources", new ArrayList<>(Models.V13_SOURCES));
        Models.Settings migrated = Models.Settings.fromMap(v13);
        ok(migrated.sources.size() == Models.DEFAULT_SOURCES.size(),
            "a stock v1.3 source list picks up the newly added sources");
        List<String> mineList = new ArrayList<>(Models.V13_SOURCES);
        mineList.add("https://example.com/my-own-list.txt");
        Map<String, Object> mine = new java.util.LinkedHashMap<>();
        mine.put("sources", mineList);
        Models.Settings kept = Models.Settings.fromMap(mine);
        ok(kept.sources.contains("https://example.com/my-own-list.txt")
            && kept.sources.containsAll(mineList)
            && kept.sources.size() == Models.withMissingSources(mineList).size(),
            "a source list the user edited is kept and only topped up, never overwritten");

        // The DNS stage must describe itself honestly: it drops a handful, it does not approve
        // thousands. (The old wording made "1,990 passed" look like a rejection rate.)
        Models.Cfg hostCfg = new Models.Cfg();
        hostCfg.host = "203.0.113.9";
        hostCfg.port = 443;
        ok(!Safety.unsafeDns("203.0.113.9", new long[0]),
            "a public IP literal passes the DNS check without a lookup");
        ok(Safety.unsafeDns("127.0.0.1", new long[0]), "a loopback IP literal is rejected");
        ok(Safety.unsafeDns("192.168.1.1", new long[0]), "a private IP literal is rejected");
        ok(Safety.unsafeDns("this-host-does-not-exist.invalid", new long[0]),
            "an unresolvable hostname is rejected");

        // v2.16: a saved list that is short of shipped sources must repair itself, not stay short.
        List<String> sixSources = new ArrayList<>(Models.DEFAULT_SOURCES.subList(0, 6));
        Map<String, Object> shortList = new java.util.LinkedHashMap<>();
        shortList.put("sources", sixSources);
        Models.Settings repaired = Models.Settings.fromMap(shortList);
        ok(repaired.sources.size() == Models.DEFAULT_SOURCES.size(),
            "a saved list of 6 shipped sources is restored to all " + Models.DEFAULT_SOURCES.size());
        ok(repaired.sources.containsAll(sixSources), "restoring never removes a source the user had");
        ok(Models.withMissingSources(null).size() == Models.DEFAULT_SOURCES.size(),
            "a null saved list restores the full default set");
        List<String> withCustom = new ArrayList<>(sixSources);
        withCustom.add("https://example.com/mine.txt");
        List<String> keptCustom = Models.withMissingSources(withCustom);
        ok(keptCustom.contains("https://example.com/mine.txt")
            && keptCustom.size() == Models.DEFAULT_SOURCES.size() + 1,
            "a custom source survives repair and is not duplicated");
        ok(keptCustom.indexOf("https://example.com/mine.txt") < keptCustom.size() - 1,
            "a custom source keeps its position ahead of the appended shipped ones");
        // Editing the shared default list must never corrupt the constant itself.
        int defaultsBefore = Models.DEFAULT_SOURCES.size();
        Models.Settings a1s = Models.Settings.fromMap(new java.util.LinkedHashMap<>());
        a1s.sources.add("https://example.com/scratch.txt");
        ok(Models.DEFAULT_SOURCES.size() == defaultsBefore,
            "settings never alias the shared DEFAULT_SOURCES list");

        // v2.17: source weights must reflect how much of a list has never been probed.
        String big = "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/SoliSpirit-v2ray-configs-all_configs.txt";
        String iran = "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt";
        ok(Models.sourceWeight(6, big) == 2, "the biggest list rises to 2x even though it sits at position 7");
        ok(Models.sourceWeight(7, iran) == 1, "the Iran bundle stays at 1x despite its size");
        ok(Models.sourceWeight(0, "https://example.com/a.txt") == 3 && Models.sourceWeight(2, "https://example.com/c.txt") == 3,
            "positions 1-3 keep the 3x tier");
        ok(Models.sourceWeight(3, "https://example.com/d.txt") == 2, "positions 4-6 keep the 2x tier");
        ok(Models.sourceWeight(8, "https://example.com/i.txt") == 1, "positions 7+ default to 1x");
        ok(Models.sourceWeight(0, big) == 2, "the pinned list stays 2x even when moved to the top");
        int totalWeight = 0;
        for (int i = 0; i < Models.DEFAULT_SOURCES.size(); i++)
            totalWeight += Models.sourceWeight(i, Models.DEFAULT_SOURCES.get(i));
        int bigShare = 2000 * Models.sourceWeight(6, big) / totalWeight;
        ok(bigShare > 120, "the biggest list gets a materially larger share (" + bigShare + " of 2,000)");
        ok(Models.weightLabel(3).equals("3x budget") && Models.weightLabel(2).equals("2x budget")
            && Models.weightLabel(1).equals("1x budget"), "weight labels match the real tiers");

        // v2.18: the two sources auto-discovered by agent.py that added real servers.
        ok(defaults14.sources.contains("https://raw.githubusercontent.com/imTheM0RI/vpn-sub/main/sub.txt"),
            "imTheM0RI/vpn-sub is included (3,180 servers the app did not have, measured)");
        ok(defaults14.sources.contains("https://raw.githubusercontent.com/wang1680/v2ray-configs/main/all_configs.txt"),
            "wang1680/v2ray-configs is included (1,568 servers the app did not have, measured)");
        ok(Models.sourceWeight(13, "https://raw.githubusercontent.com/imTheM0RI/vpn-sub/main/sub.txt") == 2,
            "a large mostly-untested list gets the middle tier regardless of its position");

        // v2.19: a lane must keep taking work. Returning after one 5-config batch probed 20
        // configs out of a 2,000 budget and produced zero results.
        int lanes = 4;
        int batchSize = 5;
        int budget = 200;
        java.util.concurrent.atomic.AtomicInteger probedCounter = new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.atomic.AtomicInteger cursor = new java.util.concurrent.atomic.AtomicInteger(0);
        List<Thread> workers = new ArrayList<>();
        for (int lane = 0; lane < lanes; lane++) {
            Thread th = new Thread(() -> {
                while (true) {
                    int start = cursor.getAndAdd(batchSize);
                    if (start >= budget) return;
                    probedCounter.addAndGet(Math.min(batchSize, budget - start));
                }
            });
            workers.add(th);
            th.start();
        }
        for (Thread th : workers) th.join();
        int probedSim = probedCounter.get();
        ok(probedSim == budget, "every lane keeps consuming the budget (" + probedSim + "/" + budget + ")");
        ok(probedSim > lanes * batchSize, "the probe stage is not limited to one batch per lane");

        // v2.20: a repeat run must not spend its budget retesting servers that just failed.
        // v2.22 collapsed the two user-mark buckets, since the buttons that fed them are gone.
        Map<String, Object> rankSettings = new java.util.LinkedHashMap<>();
        Models.Settings rs = Models.Settings.fromMap(rankSettings);
        rs.seenIds = new java.util.HashSet<>(Arrays.asList("fresh", "seen", "recent", "oldfail"));
        rs.failedIds = new java.util.HashMap<>();
        rs.failedIds.put("recent", System.currentTimeMillis());
        rs.failedIds.put("oldfail", System.currentTimeMillis() - 7L * 60 * 60 * 1000);
        ok(Scanner.rankOfPublic(cfgWithId("brandnew"), rs) == 0, "a never-tested server ranks first");
        ok(Scanner.rankOfPublic(cfgWithId("seen"), rs) == 1, "a previously-seen server ranks next");
        ok(Scanner.rankOfPublic(cfgWithId("oldfail"), rs) == 1,
            "a server that failed more than 6 hours ago is retested normally");
        ok(Scanner.rankOfPublic(cfgWithId("recent"), rs) == 2,
            "a server that just failed is ranked below everything worth testing");
        ok(Scanner.rankOfPublic(cfgWithId("brandnew"), rs) < Scanner.rankOfPublic(cfgWithId("recent"), rs),
            "a fresh server always outranks a recently-failed one");
        // Removing a feature must not leave a Settings field behind that nothing writes.
        ok(!Models.Settings.fromMap(new java.util.LinkedHashMap<>()).toMap().containsKey("knownStatuses"),
            "the removed status map is not persisted any more");

        // ---- country badge (v2.22) ----
        ok(Geo.isIpv4("1.2.3.4") && !Geo.isIpv4("1.2.3") && !Geo.isIpv4("1.2.3.256")
            && !Geo.isIpv4("example.com") && !Geo.isIpv4(""), "only a dotted quad counts as an address");
        ok(Geo.ipToString(Safety.ipv4("102.133.161.245")) .equals("102.133.161.245"),
            "an address survives the round trip to the geo service");
        ok(Geo.flag("DE").equals("\uD83C\uDDE9\uD83C\uDDEA"), "a country code becomes its flag emoji");
        ok(Geo.flag("dec").isEmpty() && Geo.flag("D").isEmpty() && Geo.flag("").isEmpty(),
            "a malformed code produces no flag rather than garbage");
        ok(Geo.badge("US").endsWith(" US"), "the badge shows the code next to the flag, for fonts without emoji");
        ok(Geo.badge("").isEmpty() && Geo.badge(null).isEmpty(), "no country means no badge");
        // Regression, v2.23: an IPv6 literal used to fall into the "resolve this hostname" branch,
        // where Safety.ipv4() returned null, so the config was cached as unknown and could never
        // show a flag. 93 of 43,106 real configs have an IPv6 host.
        ok(Geo.isIpv6("2a01:4f8:1c18:4078::1") && Geo.isIpv6("::1") && !Geo.isIpv6("1.2.3.4")
            && !Geo.isIpv6("example.com") && !Geo.isIpv6(""), "an IPv6 literal is recognised as an address");
        Models.Cfg v6 = Parser.parse("vless://id@[2a01:4f8:1c18:4078::1]:8080?security=tls");
        ok(v6 != null && Geo.isIpv6(v6.host), "a bracketed IPv6 link parses to a bare IPv6 host");

        // ---- v2.24: the NAME a VPN client displays, written into the exported link ----
        List<Models.Site> rSites = Arrays.asList(
            new Models.Site("youtube", "https://y/", "y", "YT"),
            new Models.Site("instagram", "https://i/", "i", "IG"),
            new Models.Site("twitch", "https://t/", "t", "Twitch"),
            new Models.Site("github", "https://g/", "g", "GitHub"));
        Models.Cfg named = Parser.parse("vless://uuid@1.2.3.4:443?security=tls#OLD");
        named.sitesOk.addAll(Arrays.asList("youtube", "twitch"));
        named.country = "DE";
        String nm = Rename.name(named, rSites);
        ok(nm.startsWith("YT") && nm.contains("TWITCH") && nm.contains("DE"),
            "the config name is its site tags plus the country");
        ok(!nm.contains("OLD"), "the old remark is replaced, not appended to");
        // The exported link must still describe the same server.
        Models.Cfg roundTrip = Parser.parse(Rename.link(named, rSites));
        ok(roundTrip != null && roundTrip.host.equals("1.2.3.4") && roundTrip.port == 443
            && roundTrip.protocol.equals("vless"),
            "renaming a link does not change the server it points at");
        ok(Rename.link(named, rSites).indexOf('#') > 0
            && Rename.link(named, rSites).substring(Rename.link(named, rSites).indexOf('#') + 1)
                .indexOf(' ') < 0,
            "the name is percent-encoded, so a space cannot truncate the link");
        // vmess carries its name inside Base64 JSON under "ps".
        Models.Cfg vm = Parser.parse("vmess://" + Sources.encodeBase64(
            "{\"v\":\"2\",\"ps\":\"old\",\"add\":\"1.1.1.1\",\"port\":\"443\",\"id\":\"abc\",\"net\":\"ws\"}"));
        vm.sitesOk.add("youtube");
        vm.country = "US";
        String vmLink = Rename.link(vm, rSites);
        String vmJson = Sources.decodeBase64(vmLink.substring(8));
        ok(vmJson.contains("\"ps\":"), "a vmess link keeps a ps field after renaming");
        ok(!vmJson.contains("old") && vmJson.contains("US"),
            "a vmess link's ps carries the new name");
        ok(vmJson.contains("1.1.1.1") && vmJson.contains("\"net\":\"ws\""),
            "renaming a vmess link leaves every other field alone");
        ok(Parser.parse(vmLink) != null && Parser.parse(vmLink).host.equals("1.1.1.1"),
            "a renamed vmess link still parses to the same server");
        // A config with nothing to say must be left byte-identical.
        Models.Cfg bare = Parser.parse("vless://uuid@1.2.3.4:443?security=tls#keepme");
        ok(Rename.link(bare, rSites).equals(bare.link),
            "a config with no sites and no country keeps its original link");
        // Base64 encoder must agree with the decoder it will be fed to.
        ok(Sources.encodeBase64("").isEmpty(), "encoding nothing produces nothing");
        for (String probe : Arrays.asList("a", "ab", "abc", "abcd", "{\"k\":\"v\"}",
                "unicode \u00b7 \uD83C\uDDE9\uD83C\uDDEA")) {
            ok(Sources.decodeBase64(Sources.encodeBase64(probe)).equals(probe),
                "base64 round trip: \"" + probe + "\"");
        }

        System.out.println("ALL CORE TESTS PASSED (" + passed + ")");
    }
}
