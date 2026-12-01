package com.rayfinder.java;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class Models {
    private Models() {}

    // Ordered by measured live yield, best first (real Xray proxy tests against 3,000+ live
    // configs, Nov 2026). Overlapping tiers are deliberately NOT all included: the 0xRadikal
    // fast/secure/google/top100 files are subsets of its verified file, so adding them only
    // costs download time and yields no new servers. Each entry below contributes new servers.
    public static final List<String> DEFAULT_SOURCES = Arrays.asList(
        // 1. verified tier: every entry answered a real proxied request in 3 rounds (~95% alive)
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
        // 2. v2go: deduped working set, four protocols, rebuilt every 6 hours (~80% alive)
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
        // 3-6. small lists, each with a high live rate (~70-95%); they run dry early and the
        //      leftover slots go to the large lists below
        "https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/all_configs.txt",
        "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY.txt",
        "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/main/configs/proxy_configs_deduplicated.txt",
        "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/iran_top100_checked.txt",
        // 7. large multi-source aggregator, thousands of distinct servers (~30% alive here)
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/SoliSpirit-v2ray-configs-all_configs.txt",
        // 8. Iran-focused bundle: REALITY/XTLS/Hysteria2, the protocols that survive active
        //    probing. Huge and weak from outside Iran, so it is throttled to a small share.
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt",
        // 9-13. Taken from the Python agent's list after measuring both sets the same way
        //       (2026-11-27): these five held 3,565 safe unique servers the app did not have,
        //       most of them never probed before. The script's other sources were either dead
        //       (Epodonios, ebrasha) or already covered here (morpheusadam, 0xRadikal,
        //       hamedcode, sakha1370, barry-far).
        "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
        "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
        "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
        "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
        // 14-15. Taken from the Python agent's own auto-discovery, measured against the pool above
        //        (2026-11-27): these two added 3,180 and 1,568 servers the app did not have.
        "https://raw.githubusercontent.com/imTheM0RI/vpn-sub/main/sub.txt",
        "https://raw.githubusercontent.com/wang1680/v2ray-configs/main/all_configs.txt"
    );

    /**
     * The source list shipped up to v2.13. Anyone still on that exact list is moved onto the new
     * one, so an existing install picks up the five added sources without touching Settings.
     * A list the user has edited in any way is left alone.
     */
    static final List<String> V13_SOURCES = Arrays.asList(
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
        "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
        "https://raw.githubusercontent.com/SoliSpirit/SolVPN/main/all_configs.txt",
        "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY.txt",
        "https://raw.githubusercontent.com/YawStar/Proxy-Hunter/main/configs/proxy_configs_deduplicated.txt",
        "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output_iran/iran_top100_checked.txt",
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/SoliSpirit-v2ray-configs-all_configs.txt",
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt"
    );

    // Kept so existing saved settings still get the same priority ordering.
    public static final List<String> PRIORITY_SOURCES = DEFAULT_SOURCES;

    /**
     * Every source the app knows how to ship, newest first. Used to *repair* a saved list that
     * is missing shipped entries, so an upgrade can never leave the app running a partial list
     * for the rest of its life.
     */
    public static final Set<String> KNOWN_SOURCES = java.util.Collections.unmodifiableSet(
        new java.util.LinkedHashSet<>(DEFAULT_SOURCES));

    /**
     * Adds any shipped source that a saved list is missing.
     *
     * Why this exists: upgrades used to be all-or-nothing. If a saved list was not byte-for-byte
     * one of the two known defaults, it was simply kept — so a list that had lost a line (a
     * mistyped edit, an interrupted save, a phone that shipped an older set) stayed short
     * forever, and the app quietly ran on 6 sources while the log said nothing about it.
     * Appending the missing shipped entries is the only behaviour that cannot make things worse:
     * everything still passes the same checks, and nothing the user typed is ever removed.
     */
    public static List<String> withMissingSources(List<String> saved) {
        List<String> out = new ArrayList<>();
        if (saved != null) for (String u : saved) if (u != null && !u.trim().isEmpty()) out.add(u.trim());
        for (String shipped : DEFAULT_SOURCES) if (!out.contains(shipped)) out.add(shipped);
        return out;
    }

    /**
     * How much of the probe budget each source gets, decided by its position in the list the user
     * sees in Settings — move a list up and it gets more. Three tiers: 3x, 2x and 1x.
     *
     * The tier of a source is a judgement about how much of its list has never been probed, not
     * only how alive it is. Aliveness decides *how many results* per probe; it does not decide
     * how much the app still needs to learn.
     *
     * MEASURED, which is why two entries below are pinned rather than positional:
     *  - The single largest list (10Dream/sub-mod, 11,885 links -> 4,820 servers) is the one
     *    source whose 1x weight was chosen before it became the biggest. Moving it to 2x is the
     *    cheapest way to convert probe budget into servers nobody has tested.
     *  - The Iran bundle (morpheusadam, 2,684 links -> 1,978 servers) is weak from outside Iran,
     *    so it stays at 1x despite its size.
     *
     * So 10Dream is pinned to tier 2 and morpheusadam pinned to tier 1; every other source
     * follows its position, which keeps Settings in control for everything the user may move.
     */
    private static final String PINNED_TIER2 =
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/normal/SoliSpirit-v2ray-configs-all_configs.txt";
    private static final String PINNED_TIER1 =
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt";
    /** Large lists whose servers are mostly never probed: they need the middle tier by size. */
    private static final Set<String> TIER2_BY_SIZE = new java.util.HashSet<>(Arrays.asList(
        "https://raw.githubusercontent.com/imTheM0RI/vpn-sub/main/sub.txt",
        "https://raw.githubusercontent.com/wang1680/v2ray-configs/main/all_configs.txt"));

    /** Weight by position, as shown in Settings. */
    public static int sourceWeight(int rankIndex) {
        if (rankIndex < 3) return 3;   // measured ~80-95% alive: cheapest results per probe
        if (rankIndex < 6) return 2;   // measured ~30-80% alive
        return 1;                      // long tail: still probed, just proportionally less
    }

    /** Weight by source URL: the pinned exceptions above, then position. */
    public static int sourceWeight(int rankIndex, String url) {
        if (PINNED_TIER2.equals(url) || TIER2_BY_SIZE.contains(url)) return 2;
        if (PINNED_TIER1.equals(url)) return 1;
        return sourceWeight(rankIndex);
    }
    /** The check sites in effect. One definition, used by the UI, diagnostics and the scanner. */
    public static List<Site> effectiveSites(Settings settings) {
        if (settings == null || settings.sites == null || settings.sites.isEmpty()) return DEFAULT_SITES;
        return settings.sites;
    }

    /**
     * Keeps only lines the fetch stage can actually use. Unsolicited output used to drop them
     * silently, so a mistyped URL just meant fewer results with no explanation.
     */
    /**
     * The exact text "Copy all configs" puts on the clipboard: every config in the list, one link
     * per line, in the order the list is shown, skipping anything with no link.
     *
     * Kept Android-free so the behaviour is covered by the core tests: the button, the label's
     * count and the clipboard must never disagree about what "all" means.
     */
    public static String linksText(List<Cfg> configs) {
        return linksText(configs, null);
    }

    /**
     * Same as {@link #linksText(List)}, but the displayed text for each config is supplied by the
     * caller. Used to put the sites+country name into the link a user copies, without changing what
     * is stored: the exporter decides the text, the model stays the source-list link.
     */
    public static String linksText(List<Cfg> configs, LinkText text) {
        StringBuilder b = new StringBuilder();
        if (configs == null) return "";
        for (Cfg c : configs) {
            if (c == null) continue;
            String link = text == null ? c.link : text.of(c);
            if (link == null) link = c.link;
            link = link == null ? "" : link.trim();
            if (link.isEmpty()) continue;
            b.append(link).append('\n');
        }
        return b.toString();
    }

    /** Supplies the text a config contributes to a copied/shared list. */
    public interface LinkText {
        String of(Cfg cfg);
    }

    public static List<String> usableSources(List<String> sources) {
        List<String> out = new ArrayList<>();
        if (sources == null) return out;
        for (String raw : sources) {
            String url = raw == null ? "" : raw.trim();
            if (url.isEmpty()) continue;
            if (!url.startsWith("https://") && !url.startsWith("http://")) continue;
            if (!out.contains(url)) out.add(url);
        }
        return out;
    }

    /** Short human wording of a source's share of the probe budget. */
    public static String weightLabel(int w) {
        if (w >= 3) return "3x budget";
        if (w == 2) return "2x budget";
        return "1x budget";
    }

    public static final String BLOCKLIST_URL =
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset";
    // Same two checks the working Python agent uses: plain HTTP first, then real TLS.
    public static final String PING_URL = "http://cp.cloudflare.com/generate_204";
    /**
     * Second plain-HTTP liveness target, tried CONCURRENTLY with PING_URL. A config passes the
     * gate if either answers. Measured on real configs: 2 of 24 that carried real HTTPS traffic
     * were being killed because cp.cloudflare alone refused them, while gstatic answered.
     * This is not an extra gate and not the HTTPS check that was removed in v2.5 — it is the
     * same single gate with a second target, so it costs no extra wall time.
     */
    public static final String PING_URL_ALT = "http://www.gstatic.com/generate_204";
    public static final String PING_URL_HTTPS = "https://www.gstatic.com/generate_204";
    // 100 KB is enough to measure throughput; the old 300 KB cost 3x the mobile data.
    public static final String SPEED_URL = "https://speed.cloudflare.com/__down?bytes=100000";
    public static final int MIN_SITES_OK = 1;
    private static final long BLOCKLIST_TTL_MS = 24L * 60 * 60 * 1000;

    public static final class Settings {
        public List<String> sources = new ArrayList<>(DEFAULT_SOURCES);
        public String extraLinks = "";
        public boolean blockPrivate = true;
        public boolean useBlocklist = true;
        public boolean allowUnencrypted = false;
        public boolean allowInsecure = false;
        public int maxResults = 30;
        /**
         * How many parsed configs are probed before the slow per-config verification.
         *
         * Raised 1,000 -> 2,000 in v2.14 (measured throughput made 1,000 leave the scan clock
         * unused) and the ceiling raised from 5,000 to the whole pool in v2.15.
         *
         * The scan stops on its own when the 20-minute clock runs out, around 1,550 configs at
         * the measured 79 configs/min - so this number is a ceiling, not a promise. Setting it
         * to 10,000 does not slow the scan down; it just lets the clock be the only limit, which
         * is what "find me as many as you can" should mean.
         */
        public int testCount = 2000;
        /** Quality gates for the final verification. */
        public int minSpeedKbps = 200;
        public int minSitesOk = 1;
        /** Optional: require one more HTTPS check after the speed/site tests. */
        public boolean requireStability = false;
        /** Editable list of reachability checks. Defaults to the built-in five. */
        public List<Site> sites = new ArrayList<>(DEFAULT_SITES);
        /** Endpoint ids already probed in earlier runs. Not persisted here — Store owns it. */
        public Set<String> seenIds = new HashSet<>();
        /**
         * Endpoint ids that were probed AND failed the traffic test, with the time it happened.
         * Not persisted here — Store owns it.
         *
         * Why this exists: without it, a server that has failed every gate for ten runs is in
         * exactly the same rank bucket as one that has simply not been tested recently, so once
         * the fresh pool runs out the budget goes back to servers already proven dead. Measured
         * on a 5,000-server pool with a 2,000 budget: run 4 probed 0 new servers. Retesting a
         * server that failed an hour ago is not the same as testing a new one.
         */
        public Map<String, Long> failedIds = new HashMap<>();
        /** Threat blocklist cached for a day so repeated scans don't redownload it. */
        public String cachedBlocklist = "";
        public long cachedBlocklistAt;

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sources", sources);
            m.put("extraLinks", extraLinks);
            m.put("blockPrivate", blockPrivate);
            m.put("useBlocklist", useBlocklist);
            m.put("allowUnencrypted", allowUnencrypted);
            m.put("allowInsecure", allowInsecure);
            m.put("maxResults", maxResults);
            m.put("testCount", testCount);
            m.put("minSpeedKbps", minSpeedKbps);
            m.put("minSitesOk", minSitesOk);
            m.put("requireStability", requireStability);
            List<Object> siteList = new ArrayList<>();
            for (Site site : sites) siteList.add(site.toMap());
            m.put("sites", siteList);
            // The blocklist itself is NOT part of the settings blob: it is 71 KB of text that
            // was being re-serialised and rewritten on the UI thread on every save. Store
            // persists it once, under its own key.
            m.put("cachedBlocklistAt", cachedBlocklistAt);
            return m;
        }

        public static Settings fromMap(Map<String, Object> m) {
            Settings s = new Settings();
            if (m == null) return s;
            Object src = m.get("sources");
            if (src instanceof List) {
                List<String> list = new ArrayList<>();
                for (Object o : Json.arr(src)) list.add(Json.str(o));
                // Migrate settings saved by v1.3 (13 heavy lists) to the lighter default set.
                boolean oldDefaults = false;
                for (String u : list) if (u.contains("barry-far/V2ray-Config")) oldDefaults = true;
                if (!list.isEmpty() && !oldDefaults) {
                    // Always its own copy: a saved list must never alias DEFAULT_SOURCES, which
                    // is shared state that the UI edits.
                    s.sources = withMissingSources(list);
                }
            }
            s.extraLinks = Json.str(m.get("extraLinks"));
            s.blockPrivate = Json.bool(m.get("blockPrivate"), true);
            s.useBlocklist = Json.bool(m.get("useBlocklist"), true);
            s.allowUnencrypted = Json.bool(m.get("allowUnencrypted"), false);
            s.allowInsecure = Json.bool(m.get("allowInsecure"), false);
            s.maxResults = Math.max(10, Math.min(500, Json.num(m.get("maxResults"), 30)));
            s.testCount = Math.max(50, Math.min(20000, Json.num(m.get("testCount"), 2000)));
            // A settings blob written before minSpeedKbps existed has no key at all, and the
            // documented default for a fresh install is 200 - not 500. Falling back to 500 here
            // silently re-imposed the strict gate on every upgraded install, which is exactly the
            // "almost everything is rejected at speed" symptom this field was tuned to avoid.
            int savedSpeed = Json.num(m.get("minSpeedKbps"), 200);
            int savedSites = Json.num(m.get("minSitesOk"), 1);
            // Migrate the too-strict v2.0 defaults (500 kbps + 2 sites, both written out
            // explicitly by that version) back to a usable balance. This must run on the SAVED
            // values only, which is why the fallbacks above are the real defaults now.
            if (savedSpeed == 500 && savedSites == 2) {
                savedSpeed = 300;
                savedSites = 1;
            }
            s.minSpeedKbps = Math.max(50, Math.min(5000, savedSpeed));
            Object savedSitesList = m.get("sites");
            if (savedSitesList instanceof List && !Json.arr(savedSitesList).isEmpty()) {
                List<Site> parsed = new ArrayList<>();
                for (Object o : Json.arr(savedSitesList)) {
                    Site site = Site.fromMap(Json.obj(o));
                    if (site != null) parsed.add(site);
                }
                if (!parsed.isEmpty()) s.sites = parsed;
            }
            s.minSitesOk = Math.max(1, Math.min(s.sites.size(), savedSites));
            s.requireStability = Json.bool(m.get("requireStability"), false);
            s.cachedBlocklist = Json.str(m.get("cachedBlocklist"));
            s.cachedBlocklistAt = m.get("cachedBlocklistAt") instanceof Number
                ? ((Number) m.get("cachedBlocklistAt")).longValue() : 0;
            return s;
        }

        public boolean blocklistFresh() {
            return !cachedBlocklist.isEmpty()
                && System.currentTimeMillis() - cachedBlocklistAt < BLOCKLIST_TTL_MS;
        }
    }

    public static final class Cfg {
        public String link;
        public String source;
        public String protocol;
        public String host;
        public int port;
        public Map<String, Object> outbound;
        public List<String> traits = new ArrayList<>();
        public String id;
        public int pingMs;
        public double speedKbps;
        public List<String> sitesOk = new ArrayList<>();
        /**
         * Two-letter country code of the server, filled in after the scan by {@link Geo}.
         * Persisted so a card shows its flag immediately on the next launch instead of waiting
         * for a lookup. Empty means "not known", which is a normal state, not an error.
         *
         * This replaced a `status` field ("works" / "dead") that existed only to back the
         * ✓ Works / ✗ Dead buttons. Those were removed in v2.22 along with everything that fed
         * them: the field itself, the persisted `statuses` map, and the two rank buckets that
         * read it. See the note on {@link Settings#failedIds} for what replaces them.
         */
        public String country = "";
        /** Set when this run's real-traffic test passed. Transient: never persisted. */
        public boolean passed;
        public boolean updated; // re-verified this run after appearing in an earlier run
        public long addedAt;

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("link", link); m.put("source", source); m.put("protocol", protocol);
            m.put("host", host); m.put("port", port); m.put("outbound", outbound);
            m.put("traits", traits); m.put("id", id); m.put("pingMs", pingMs);
            m.put("speedKbps", speedKbps); m.put("sitesOk", sitesOk);
            m.put("country", country); m.put("addedAt", addedAt);
            return m;
        }

        public static Cfg fromMap(Map<String, Object> m) {
            Cfg c = new Cfg();
            c.link = Json.str(m.get("link")); c.source = Json.str(m.get("source"));
            c.protocol = Json.str(m.get("protocol")); c.host = Json.str(m.get("host"));
            c.port = Json.num(m.get("port"), 0); c.outbound = Json.obj(m.get("outbound"));
            for (Object o : Json.arr(m.get("traits"))) c.traits.add(Json.str(o));
            for (Object o : Json.arr(m.get("sitesOk"))) c.sitesOk.add(Json.str(o));
            c.id = Json.str(m.get("id")); c.pingMs = Json.num(m.get("pingMs"), 0);
            Object sp = m.get("speedKbps");
            c.speedKbps = sp instanceof Number ? ((Number) sp).doubleValue() : 0;
            c.country = Json.str(m.get("country"));
            // A saved blob from before v2.22 carries "status" instead. It is ignored rather
            // than deleted: Cfg.fromMap builds a fresh object, so the field simply stops
            // existing once the state is next written.
            c.addedAt = m.get("addedAt") instanceof Number ? ((Number) m.get("addedAt")).longValue() : 0;
            if (c.id.isEmpty()) c.id = Safety.endpointKey(c.outbound);
            return c;
        }
    }

    public static final class Candidate {
        public final String link, source;
        public Candidate(String link, String source) { this.link = link; this.source = source; }
    }

    public static final class Site {
        public final String key, url, match, label;
        public Site(String key, String url, String match, String label) {
            this.key = key; this.url = url; this.match = match; this.label = label;
        }
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("key", key); m.put("url", url); m.put("match", match); m.put("label", label);
            return m;
        }
        static Site fromMap(Map<String, Object> m) {
            String url = Json.str(m.get("url"));
            String match = Json.str(m.get("match"));
            if (!url.startsWith("http://") && !url.startsWith("https://")) return null;
            if (match.isEmpty()) return null;
            String label = Json.str(m.get("label"));
            if (label.isEmpty()) label = url;
            String key = Json.str(m.get("key"));
            if (key.isEmpty()) key = key(label);
            return new Site(key, url, match, label);
        }
    }

    // Measured through real working proxies: "claude.ai" answered 0 of 30 configs that other
    // sites answered fine, so it was dead weight that could only ever waste time. GitHub is
    // static HTML with a stable word, so it is a dependable signal. These five are a mix of
    // blocked-in-Iran sites on purpose: one passing means the tunnel really works.
    public static final List<Site> DEFAULT_SITES = Arrays.asList(
        new Site("youtube", "https://www.youtube.com/", "youtube", "YT"),
        new Site("instagram", "https://www.instagram.com/", "instagram", "IG"),
        new Site("twitch", "https://www.twitch.tv/", "twitch", "Twitch"),
        new Site("aistudio", "https://aistudio.google.com/", "ai studio", "AIStudio"),
        new Site("github", "https://github.com/", "github", "GitHub")
    );

    /** Kept for older code/tests that referenced SITES directly. */
    public static final List<Site> SITES = DEFAULT_SITES;

    private static String key(String label) {
        StringBuilder b = new StringBuilder();
        for (char c : label.toLowerCase(Locale.ROOT).toCharArray()) {
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) b.append(c);
            else if (b.length() > 0 && b.charAt(b.length() - 1) != '_') b.append('_');
        }
        while (b.length() > 0 && b.charAt(b.length() - 1) == '_') b.setLength(b.length() - 1);
        return b.length() == 0 ? "site" + b.length() : b.toString();
    }

    /** One site per line: "Label | https://url | match word". */
    public static List<Site> parseSites(String text) {
        List<Site> out = new ArrayList<>();
        if (text == null) return out;
        for (String line : text.split("\\r?\\n", -1)) {
            String[] parts = line.split("\\|", -1);
            if (parts.length < 3) continue;
            String label = parts[0].trim();
            String url = parts[1].trim();
            String match = parts[2].trim().toLowerCase(Locale.ROOT);
            if (label.isEmpty() || match.isEmpty()) continue;
            if (!url.startsWith("http://") && !url.startsWith("https://")) continue;
            String k = key(label);
            out.add(new Site(k, url, match, label));
        }
        return out;
    }

    public static String sitesToText(List<Site> sites) {
        StringBuilder b = new StringBuilder();
        for (Site s : sites) b.append(s.label).append(" | ").append(s.url).append(" | ").append(s.match).append('\n');
        return b.toString();
    }
}
