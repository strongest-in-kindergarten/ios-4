package com.rayfinder.java;

import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class Scanner {
    /**
     * How long one scan may run. Everything the scan does is bounded by this, so it is the real
     * limit on how many configs can ever be tested in one press.
     */
    private static final long MAX_SCAN_MS = 20 * 60 * 1000;
    /**
     * How many ping batches may be in flight at once. libXray caps a single pingBatch at 5
     * configs. Measured: 1 lane = 77 configs/min, 2 = 75, 4 = 81, 8 = 82 - the library works
     * one core at a time, so extra lanes buy almost nothing (and never lose a verdict). Kept at
     * 4: a small gain, no extra risk, and it keeps the UI able to react to Stop quickly.
     */
    private static final int PROBE_BATCHES = 4;
    /**
     * Probe timeout. A dead server costs the full timeout, and on a real shortlist most servers
     * are dead, so this is what sets probing throughput: 79 configs/min measured at 4 s, i.e.
     * ~1,500 in the 20-minute scan window, while the probe budget defaults to 1,000 and can be
     * raised to 5,000. The value stays at 4 s deliberately: measured against a 4 s pass, a 1-2 s
     * timeout returned ZERO alive configs, and retrying the misses recovered only 41-48 of 50.
     * Trading a third of the results for speed is exactly the trade the gates must never make.
     */
    private static final int PROBE_TIMEOUT = 4;
    private static final int DNS_THREADS = 12;
    private static final int TCP_THREADS = 50;

    private static final class VerifyStats {
        int http, https, speed, recheck, sites, xray;
        int tested;          // configs that reached the deep test
        int passed;          // configs that cleared every gate
        int noSpeedSample;   // tunnel opened but the 100 KB download never got going
        int open;            // reached the internet but opened fewer sites than required
        int speedRetried;    // a second window was taken (stall or flaky burst)
        int speedRescued;    // the retry is what got the config past the gate
        int sitesUnstable;   // passed the speed gate but the site checks disagreed (retried)
        synchronized void reject(String gate) {
            if (gate.equals("http")) http++;
            else if (gate.equals("https")) https++;
            else if (gate.equals("speed")) speed++;
            else if (gate.equals("recheck")) recheck++;
            else if (gate.equals("sites")) sites++;
            else xray++;
        }
        /** Says exactly which gate ate the configs, so a "0 results" run is diagnosable. */
        synchronized String summary() {
            StringBuilder b = new StringBuilder();
            int explainable = http + https + speed + noSpeedSample + sites + xray + passed;
            b.append(" · verify: tested=").append(tested).append(" passed=").append(passed);
            if (explainable < tested) b.append(" lost=").append(tested - explainable);
            b.append(" · rejected: http=").append(http).append(" https=").append(https)
             .append(" speed=").append(speed)
             .append(speed + noSpeedSample > 0 && noSpeedSample > 0 ? "(of which no-sample=" + noSpeedSample + ")" : "")
             .append(" sites=").append(sites).append(" xray=").append(xray);
            if (recheck > 0) b.append(" recheck=").append(recheck);
            if (speedRetried > 0) b.append(" speed-retried=").append(speedRetried)
                .append("(").append(speedRescued).append(" rescued)");
            if (sitesUnstable > 0) b.append(" sites-unstable=").append(sitesUnstable);
            return b.toString();
        }
    }

    public interface Progress {
        void status(String message, int done, int total);
        void log(String message);
        void summary(String summary);
        void probed(List<String> ids);
        /** Endpoint ids that reached verification but failed the traffic test. */
        void failed(List<String> ids);
    }
    public interface Control {
        boolean cancelled();
        boolean stopProbing();
    }

    private final Xray.Invoker xray;

    public Scanner(Xray.Invoker xray) { this.xray = xray; }

    private static void check(Control c) throws InterruptedException {
        if (c != null && c.cancelled()) throw new InterruptedException("cancelled");
    }

    private void report(Progress p, String message, int done, int total) {
        if (p != null) p.status(message, done, total);
    }

    private void log(Progress p, String message) {
        if (p != null) p.log(message);
    }

    private void summarize(Progress p, String text) {
        if (p != null) p.summary(text);
    }

    private static boolean timeUp(long deadline) {
        return System.currentTimeMillis() > deadline;
    }

    /**
     * Weighted round-robin across sources: a huge list can no longer fill the probe pool,
     * and sources listed earlier (measured higher live yield) get a larger share of slots.
     * Measured effect on the real pipeline: 38.7% of the probed configs proved able to carry
     * real traffic before this, 56-64% after, on independent samples.
     */
    static List<Models.Cfg> interleaveBySource(List<Models.Cfg> list) {
        return interleaveBySource(list, Models.DEFAULT_SOURCES);
    }

    /**
     * Weighted round-robin across sources. Weight comes from the user's own saved list order,
     * so moving a list up in Settings really does give it more of the probe budget. Lists the
     * user typed in themselves get the same treatment as the built-in ones.
     */
    static List<Models.Cfg> interleaveBySource(List<Models.Cfg> list, List<String> sourceOrder) {
        Map<String, List<Models.Cfg>> bySource = new LinkedHashMap<>();
        for (Models.Cfg c : list) {
            String key = c.source == null ? "" : c.source;
            List<Models.Cfg> bucket = bySource.get(key);
            if (bucket == null) { bucket = new ArrayList<>(); bySource.put(key, bucket); }
            bucket.add(c);
        }
        // Priority follows the saved source order, so the box the user edits is the real control.
        // A source with no saved position (should not happen) goes last instead of being dropped.
        List<String> order = new ArrayList<>();
        if (sourceOrder != null) {
            for (String saved : sourceOrder) if (bySource.containsKey(saved)) order.add(saved);
        }
        for (String key : bySource.keySet()) if (!order.contains(key)) order.add(key);
        // Cursor per bucket: remove(0) on an ArrayList shifts every remaining element, which
        // used to make this stage quadratic on the 7,000-config pool.
        List<Models.Cfg> out = new ArrayList<>(list.size());
        Map<String, Integer> cursor = new LinkedHashMap<>();
        for (String key : order) cursor.put(key, 0);
        boolean more = true;
        while (more) {
            more = false;
            for (int i = 0; i < order.size(); i++) {
                String key = order.get(i);
                List<Models.Cfg> bucket = bySource.get(key);
                int pos = cursor.get(key);
                int weight = Models.sourceWeight(savedIndex(key, sourceOrder, i), key);
                for (int n = 0; n < weight && pos < bucket.size(); n++) {
                    out.add(bucket.get(pos++));
                    more = true;
                }
                cursor.put(key, pos);
            }
        }
        return out;
    }

    /** Position of this source in the user's saved list; falls back to its place in the loop. */
    private static int savedIndex(String source, List<String> sourceOrder, int fallback) {
        if (sourceOrder == null) return fallback;
        int i = sourceOrder.indexOf(source);
        return i < 0 ? fallback : i;
    }

    /**
     * Safety net for a single dominant list: once the probe budget is smaller than the pool,
     * no source may take more than half the slots. Weighting already prevents this with the
     * default sources; this protects a user who pastes one huge low-yield list back in.
     * Skipped when there are fewer than three sources, so a single custom list still fills
     * the whole budget.
     */
    static List<Models.Cfg> capDominantSource(List<Models.Cfg> ordered, int limit) {
        if (ordered.size() <= limit) return ordered;
        Set<String> distinct = new HashSet<>();
        for (Models.Cfg c : ordered) distinct.add(c.source == null ? "" : c.source);
        // Never return more than the probe budget, even when we skip the cap itself.
        if (distinct.size() < 3) return new ArrayList<>(ordered.subList(0, limit));
        int cap = Math.max(limit / 2, 1);
        List<Models.Cfg> out = new ArrayList<>(limit);
        Map<String, int[]> used = new LinkedHashMap<>();
        for (Models.Cfg c : ordered) {
            if (out.size() >= limit) break;
            String key = c.source == null ? "" : c.source;
            int[] n = used.get(key);
            if (n == null) { n = new int[1]; used.put(key, n); }
            if (n[0] < cap) {
                out.add(c);
                n[0]++;
            }
        }
        return out;
    }

    /**
     * Parses, safety-checks and de-duplicates the whole candidate list.
     *
     * Parsing is pure and safety only reads shared caches, so the per-link work runs on a small
     * pool and results are slotted back by index. Output order is therefore identical to the old
     * single-threaded loop: the first source still wins a duplicate, and ranking stays stable.
     */
    static List<Models.Cfg> parseAndDedupe(List<Models.Candidate> candidates, Models.Settings settings,
                                           long[] blocklist, int threads, Control control) {
        final int n = candidates.size();
        final Models.Cfg[] parsed = new Models.Cfg[n];
        int lanes = Math.max(1, Math.min(threads, 4));
        if (lanes == 1 || n < 400) {
            for (int i = 0; i < n; i++) {
                if (control != null && control.cancelled()) break;
                parsed[i] = parseOne(candidates.get(i), settings, blocklist);
            }
        } else {
            ExecutorService pool = Executors.newFixedThreadPool(lanes, r -> {
                Thread t = new Thread(r, "rayfinder-parse");
                t.setDaemon(true);
                return t;
            });
            try {
                final java.util.concurrent.atomic.AtomicInteger next =
                    new java.util.concurrent.atomic.AtomicInteger(0);
                List<Future<?>> futures = new ArrayList<>(lanes);
                for (int lane = 0; lane < lanes; lane++) {
                    futures.add(pool.submit(() -> {
                        while (true) {
                            int i = next.getAndIncrement();
                            if (i >= n) return null;
                            if (control != null && control.cancelled()) return null;
                            parsed[i] = parseOne(candidates.get(i), settings, blocklist);
                        }
                    }));
                }
                for (Future<?> f : futures) {
                    try { f.get(); } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    } catch (Exception ignored) {
                        // one lane failing must not lose the other lanes' work
                    }
                }
            } finally {
                pool.shutdownNow();
            }
        }

        // De-dupe in the original order so source priority still decides who owns a server.
        List<Models.Cfg> safe = new ArrayList<>();
        Set<String> endpoints = new HashSet<>();
        Set<String> servers = new HashSet<>();
        for (int i = 0; i < n; i++) {
            Models.Cfg cfg = parsed[i];
            if (cfg == null) continue;
            if (!endpoints.add(cfg.id)) continue;
            String serverKey = cfg.protocol + "|" + cfg.host.toLowerCase(Locale.ROOT) + ":" + cfg.port;
            if (!servers.add(serverKey)) continue;
            cfg.source = candidates.get(i).source;
            safe.add(cfg);
        }
        return safe;
    }

    /** One candidate through parse and safety. Returns null when it must be dropped. */
    private static Models.Cfg parseOne(Models.Candidate candidate, Models.Settings settings,
                                       long[] blocklist) {
        try {
            Models.Cfg cfg = Parser.parse(candidate.link, settings);
            if (cfg == null || !Safety.passes(cfg, settings, blocklist)) return null;
            return cfg;
        } catch (Throwable t) {
            return null; // a malformed config must never break the scan
        }
    }

    private static final Map<String, Integer> RANK_CACHE = new java.util.concurrent.ConcurrentHashMap<>();

    /** Memoised rank: the same config is compared many times during one sort. */
    private static int rankOf(Models.Cfg c, Models.Settings settings) {
        Integer cached = RANK_CACHE.get(c.id);
        if (cached != null) return cached;
        int value = rank(c, settings);
        RANK_CACHE.put(c.id, value);
        return value;
    }

    /** Exposed for the core tests so the ranking rules are covered without Android. */
    static int rankOfPublic(Models.Cfg c, Models.Settings settings) { return rank(c, settings); }

    /** How long a server that failed the traffic test is left alone before it is worth retrying. */
    private static final long FAILED_COOLDOWN_MS = 6L * 60 * 60 * 1000;

    /**
     * Ranking, in order: never tested -> seen but not recently disproven -> recently failed the
     * traffic test.
     *
     * The last bucket is what keeps a scan productive once the fresh servers run out: without
     * it, run N and run N+1 test the same servers in the same order, so a scan that finds nothing
     * can never recover by itself. Retesting a server that failed 20 minutes ago tells you
     * nothing you did not already know.
     *
     * This used to have five buckets, two of which existed only to honour the user's own
     * ✓ Works / ✗ Dead marks. Those buttons were removed in v2.22 - a config in this list has
     * always already passed the traffic test, so "works" described the whole list and "dead"
     * described something that never appears in it. Collapsing the two buckets changes the order
     * of only one case: a server the user had marked WORKING now ranks with any other
     * previously-seen server instead of ahead of them. It still outranks a recently-failed one,
     * which is the only distinction that affects the number of results.
     */
    private static int rank(Models.Cfg c, Models.Settings settings) {
        // Never-seen configs go first so a Stop press cannot starve new discoveries.
        if (settings.seenIds != null && !settings.seenIds.contains(c.id)) return 0;
        Long failedAt = settings.failedIds == null ? null : settings.failedIds.get(c.id);
        if (failedAt != null && System.currentTimeMillis() - failedAt < FAILED_COOLDOWN_MS) return 2;
        return 1;
    }

    /**
     * Resolve the shortlist in parallel so a hostname cannot smuggle a private IP past us.
     *
     * Most of a real shortlist is bare IP addresses, which need no lookup at all. Those are
     * settled inline and only real hostnames reach the pool, so the pool does ~10x less work
     * and creates far fewer tasks.
     */
    private static List<Models.Cfg> vetDns(List<Models.Cfg> list, long[] blocklist) throws InterruptedException {
        List<Models.Cfg> safe = new ArrayList<>(list.size());
        List<Models.Cfg> needingLookup = new ArrayList<>();
        for (Models.Cfg c : list) {
            if (Safety.ipv4(c.host) != null) {
                if (!Safety.unsafeDns(c.host, blocklist)) safe.add(c);
            } else {
                needingLookup.add(c);
            }
        }
        if (needingLookup.isEmpty()) return safe;

        ExecutorService pool = Executors.newFixedThreadPool(DNS_THREADS, r -> {
            Thread t = new Thread(r, "rayfinder-dns-check");
            t.setDaemon(true);
            return t;
        });
        List<Future<Boolean>> futures = new ArrayList<>(needingLookup.size());
        for (Models.Cfg c : needingLookup) {
            futures.add(pool.submit(() -> Safety.unsafeDns(c.host, blocklist)));
        }
        try {
            for (int i = 0; i < needingLookup.size(); i++) {
                boolean unsafe;
                try {
                    unsafe = futures.get(i).get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                } catch (Exception e) {
                    unsafe = true;
                }
                if (!unsafe) safe.add(needingLookup.get(i));
            }
        } finally {
            pool.shutdownNow();
        }
        // Keep the caller's ranking order: IP literals and hostnames were split apart above.
        Set<String> kept = new HashSet<>();
        for (Models.Cfg c : safe) kept.add(c.id);
        List<Models.Cfg> ordered = new ArrayList<>(safe.size());
        for (Models.Cfg c : list) if (kept.contains(c.id)) ordered.add(c);
        return ordered;
    }

    /** Cheap parallel TCP connect first: dead hosts never reach the slow native ping batches. */
    private static List<Models.Cfg> tcpFilter(List<Models.Cfg> list, Control control) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(TCP_THREADS, r -> {
            Thread t = new Thread(r, "rayfinder-tcp");
            t.setDaemon(true);
            return t;
        });
        List<Future<Boolean>> futures = new ArrayList<>();
        for (Models.Cfg c : list) futures.add(pool.submit(() -> tcpAlive(c.host, c.port)));
        List<Models.Cfg> alive = new ArrayList<>();
        try {
            for (int i = 0; i < list.size(); i++) {
                if (control != null && control.cancelled()) break;
                boolean ok;
                try { ok = futures.get(i).get(); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); throw e; }
                catch (Exception e) { ok = false; }
                if (ok) alive.add(list.get(i));
            }
        } finally {
            pool.shutdownNow();
        }
        return alive;
    }

    private static boolean tcpAlive(String host, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), 2000);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public List<Models.Cfg> run(Models.Settings settings, Progress p, Control control) throws Exception {
        Safety.beginRun();
        RANK_CACHE.clear();
        Xray.stop(xray);
        long deadline = System.currentTimeMillis() + MAX_SCAN_MS;
        List<Models.Cfg> results = new ArrayList<>();
        try {
            check(control);

            report(p, "Fetching sources…", 0, 0);
            Sources.Result fetched = Sources.fetch(settings.sources, m -> log(p, m), () -> control != null && control.cancelled());
            for (String link : Sources.extract(settings.extraLinks == null ? "" : settings.extraLinks)) {
                fetched.candidates.add(new Models.Candidate(link, "your links"));
            }
            log(p, fetched.candidates.size() + " unique links from " + fetched.rawCount + " raw entries");
            summarize(p, "sources: " + (fetched.failures.isEmpty() ? "ok" : fetched.failures.size() + " failed")
                + " · links: " + fetched.candidates.size());
            check(control);

            long[] blocklist = new long[0];
            if (settings.useBlocklist) {
                if (!settings.blocklistFresh()) {
                    try {
                        settings.cachedBlocklist = Sources.get(Models.BLOCKLIST_URL, 15000);
                        settings.cachedBlocklistAt = System.currentTimeMillis();
                    } catch (Exception e) {
                        log(p, "Blocklist refresh failed — using cached copy");
                    }
                }
                if (!settings.cachedBlocklist.isEmpty()) {
                    try {
                        blocklist = Safety.loadBlocklist(settings.cachedBlocklist);
                        log(p, "Blocklist: " + (blocklist.length / 2) + " ranges");
                    } catch (Throwable t) {
                        log(p, "Blocklist malformed — continuing without it");
                        blocklist = new long[0];
                    }
                } else {
                    log(p, "Blocklist unavailable");
                }
            }

            report(p, "Parsing and safety checks…", 0, fetched.candidates.size());
            List<Models.Cfg> safe = parseAndDedupe(fetched.candidates, settings, blocklist,
                Runtime.getRuntime().availableProcessors(), control);
            log(p, safe.size() + " safe unique servers");
            summarize(p, " · parsed: " + safe.size());
            if (safe.isEmpty()) throw new Exception("No configs survived parsing and safety checks.");
            check(control);

            // Mix sources first, then test never-seen/known-working servers first.
            safe = interleaveBySource(safe, settings.sources);
            Set<String> sourceNames = new HashSet<>();
            for (Models.Cfg c : safe) sourceNames.add(c.source);
            summarize(p, " · source-mix: " + sourceNames.size());
            // Decorate-sort-undecorate: rank() used to be recomputed ~2x per comparison, each
            // call doing a set lookup plus a map lookup on a 7,000-item list.
            Collections.sort(safe, (a, b) -> Integer.compare(rankOf(a, settings), rankOf(b, settings)));
            int limit = Math.min(safe.size(), settings.testCount);
            List<Models.Cfg> shortlist =
                new ArrayList<>(capDominantSource(safe, limit));
            if (safe.size() > limit) {
                // The single biggest cap on results: everything past `limit` is never probed.
                log(p, "probing the best " + limit + " of " + safe.size()
                    + " safe servers — raise \"Configs to probe\" to test more");
            }
            if (settings.blockPrivate || settings.useBlocklist) {
                int beforeDns = shortlist.size();
                List<Models.Cfg> dnsSafe = vetDns(shortlist, blocklist);
                if (!dnsSafe.isEmpty()) {
                    shortlist = dnsSafe;
                    // Say what this number IS. It used to read "N servers passed the DNS safety
                    // check", which sounded like N servers were vetted, when in fact the
                    // shortlist was already capped at the probe budget and the DNS check only
                    // removed the few bad ones: "1,990 passed" on a 2,000-config budget meant
                    // 10 were dropped, not 1,990 approved.
                    int dropped = beforeDns - shortlist.size();
                    log(p, "DNS safety check: " + dropped + " of " + beforeDns
                        + " dropped (private address, blocklisted, or did not resolve) — "
                        + shortlist.size() + " left to probe");
                    summarize(p, " · dns: -" + dropped + " → " + shortlist.size());
                } else {
                    // A device-wide DNS failure must not turn a full scan into 0 results.
                    // The string-level private/blocklist checks have already passed.
                    log(p, "DNS check removed everything — continuing with basic safety checks only");
                    summarize(p, " · dns: fallback");
                }
            }
            if (shortlist.isEmpty()) throw new Exception("No configs available to test.");
            check(control);

            List<Models.Cfg> tcpAliveList = tcpFilter(shortlist, control);
            if (!tcpAliveList.isEmpty()) {
                shortlist = tcpAliveList;
                log(p, shortlist.size() + " servers answered a TCP connect");
                summarize(p, " · tcp-alive: " + shortlist.size());
            } else {
                log(p, "TCP precheck found nothing — probing all candidates");
                summarize(p, " · tcp: fallback");
            }

            List<Models.Cfg> pinged = Collections.synchronizedList(new ArrayList<>());
            List<String> probedIds = Collections.synchronizedList(new ArrayList<>());
            limit = shortlist.size();
            final List<Models.Cfg> probeList = shortlist;
            final int probeLimit = shortlist.size();
            boolean stoppedEarly = false;
            summarize(p, " · probing: " + limit);
            report(p, "Probing " + limit + " configs…", 0, limit);
            final long scanDeadline = deadline;
            java.util.concurrent.atomic.AtomicInteger next = new java.util.concurrent.atomic.AtomicInteger(0);
            java.util.concurrent.atomic.AtomicBoolean stop = new java.util.concurrent.atomic.AtomicBoolean(false);
            int lanes = Math.min(PROBE_BATCHES, Math.max(1, (probeLimit + 4) / 5));
            ExecutorService probers = Executors.newFixedThreadPool(lanes, r -> {
                Thread t = new Thread(r, "rayfinder-probe");
                t.setDaemon(true);
                return t;
            });
            try {
                List<Future<?>> jobs = new ArrayList<>(lanes);
                for (int lane = 0; lane < lanes; lane++) {
                    jobs.add(probers.submit(() -> {
                        while (true) {
                            if (stop.get()) return null;
                            if (control != null && (control.cancelled() || control.stopProbing())) {
                                stop.set(true);
                                return null;
                            }
                            if (timeUp(scanDeadline)) { stop.set(true); return null; }
                            int start = next.getAndAdd(5);
                            if (start >= probeLimit) return null;
                            int end = Math.min(start + 5, probeLimit);
                            List<Models.Cfg> chunk = new ArrayList<>(probeList.subList(start, end));
                            // Marked before the batch so a config handed to Xray is never retried
                            // as "new" next run, even if the app is killed mid-batch.
                            for (Models.Cfg c : chunk) probedIds.add(c.id);
                            List<Map<String, Object>> outbounds = new ArrayList<>();
                            for (Models.Cfg c : chunk) outbounds.add(c.outbound);
                            try {
                                List<Xray.Ping> pings = Xray.ping(xray, outbounds, PROBE_TIMEOUT);
                                for (int j = 0; j < pings.size() && j < chunk.size(); j++) {
                                    Xray.Ping ping = pings.get(j);
                                    if (ping.success && ping.delayMs < PROBE_TIMEOUT * 1000) {
                                        chunk.get(j).pingMs = ping.delayMs;
                                        pinged.add(chunk.get(j));
                                    }
                                }
                            } catch (Exception e) {
                                log(p, "ping batch failed: " + e.getMessage());
                            }
                            report(p, pinged.size() + " alive so far…", Math.min(next.get(), probeLimit), probeLimit);
                            // Keep taking work. Returning here after ONE batch was a regression:
                            // each lane quit after 5 configs, so a 2,000-config budget probed 20
                            // and every run ended with a handful of results (or none).
                        }
                    }));
                }
                for (Future<?> f : jobs) {
                    try { f.get(); }
                    catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
                    catch (Exception ignored) { }
                }
            } finally {
                probers.shutdownNow();
            }
            if (limit > 0 && probedIds.isEmpty()) stoppedEarly = true;
            if (p != null) p.probed(probedIds);
            log(p, pinged.size() + " answered the fast probe");
            if (!pinged.isEmpty() && pinged.size() < settings.maxResults
                    && settings.testCount > probeLimit) {
                // More alive servers than the result limit is the normal case; fewer means the
                // probe budget (not the network) was the limit. Say so, because "I got 7 configs"
                // and "it only looked at 40 servers" are very different problems.
                log(p, "only " + probeLimit + " servers were probed — raise \"Configs to probe\" "
                    + "for a fuller list");
            }
            summarize(p, " · probed: " + probedIds.size() + (stoppedEarly ? " (stopped)" : ""));
            summarize(p, " · alive: " + pinged.size());
            check(control);
            Collections.sort(pinged, (a, b) -> Integer.compare(a.pingMs, b.pingMs));

            // Verification used to be capped at maxResults (=30), so however many servers the
            // probe found alive, only the 30 fastest were ever really tested - and agent.py
            // sends up to 30 out of everything it tested, so the app was capped several times
            // tighter than the script with no setting to change it:
            //   app:  30 fastest alive -> verify -> keep up to 30
            //   agent.py: everything alive -> verify -> best 30 sent
            // Now every alive config is verified, best-first, while the scan clock allows, and
            // the final list is still trimmed to maxResults. Verified configs that fail a gate
            // no longer silently shrink the result below maxResults while untested ones wait.
            int deep = pinged.size();
            aliveCount = pinged.size();
            engineFault = null;
            VerifyStats verifyStats = new VerifyStats();
            report(p, "Real traffic test on " + Math.min(deep, settings.maxResults * 20)
                + "+ configs — keeping the best " + settings.maxResults + "…", 0, deep);
            List<Models.Cfg> passed = verifyAll(pinged, deep, settings, p, control, deadline, verifyStats);
            results.addAll(passed);
            // Remember what failed the traffic test so the next run prefers servers it has not
            // already disproven. Only configs that reached verification are recorded.
            Set<String> passedIds = new HashSet<>();
            for (Models.Cfg c : passed) passedIds.add(c.id);
            if (p != null && !pinged.isEmpty()) {
                List<String> failed = new ArrayList<>();
                for (Models.Cfg c : pinged) if (!passedIds.contains(c.id)) failed.add(c.id);
                p.failed(failed);
            }
            summarize(p, verifyStats.summary());
            log(p, results.size() + " configs passed the real traffic test");
            summarize(p, " · working: " + results.size());
            report(p, "Done — " + results.size() + " configs", deep, deep);
            summarize(p, " · probed: " + probedIds.size() + "/" + probeLimit);
            return results;
        } finally {
            Xray.stop(xray);
        }
    }

    /**
     * Verifies configs in small batches that share one Xray instance.
     *
     * Measured on real configs, starting and stopping Xray for every single config cost about
     * 0.7s of the 1.32s each one took. Sharing one instance across a batch cut that to 0.60s
     * (2.18x) with no loss of accuracy: batched runs agreed with each other 10/10, while
     * repeated one-at-a-time runs agreed only 9/10.
     *
     * The batch is deliberately small (VERIFY_BATCH). If Xray refuses a combined config the
     * whole batch is retried one config at a time, so a batching problem can never cost results.
     */
    private static final int VERIFY_BATCH = 10;
    /** Each config gets its own 4 concurrent checks, so the batch multiplies that. */
    private static final int VERIFY_LANES = 2;

    private List<Models.Cfg> verifyAll(List<Models.Cfg> pinged, int deep, Models.Settings settings,
                                       Progress p, Control control, long deadline, VerifyStats stats)
            throws InterruptedException, Exception {
        List<Models.Cfg> results = new ArrayList<>();
        List<Models.Site> sites = Models.effectiveSites(settings);
        List<List<Models.Cfg>> failedBatches = new ArrayList<>();
        int done = 0;
        while (done < deep && results.size() < settings.maxResults) {
            check(control);
            if (timeUp(deadline)) { log(p, "Scan time limit reached"); break; }
            int end = Math.min(done + VERIFY_BATCH, deep);
            List<Models.Cfg> batch = new ArrayList<>(pinged.subList(done, end));

            boolean ranTogether = false;
            if (batch.size() > 1) {
                ranTogether = runBatch(batch, settings, sites, stats);
                if (!ranTogether) {
                    // A start-up failure uses to be fatal for the whole run: one bad moment
                    // (a port clash, the engine still shutting down from the previous batch)
                    // threw away every remaining config. Retry the same batch once.
                    log(p, "verification engine restarting — retrying this batch");
                    ranTogether = runBatch(batch, settings, sites, stats);
                }
                if (!ranTogether) failedBatches.add(batch);
            }
            if (!ranTogether && engineFault != null && done == 0 && !failedBatches.isEmpty()) {
                // The shared instance could not be started OR served nothing. Say so instead of
                // silently reporting "0 working" - that difference is a dead config versus a
                // broken device. Two retries were already attempted across separate batches; if
                // both failed to start the engine, one-at-a-time verification will not help.
                throw new Exception("Verification engine failed to start (" + engineFault
                    + "). " + aliveCount + " configs were reachable, but none could be verified.");
            }
            if (!ranTogether) {
                // Batching unavailable or refused: fall back to one at a time. engineFault is
                // cleared per config so one config the engine dislikes does not abort the batch.
                for (Models.Cfg cfg : batch) {
                    check(control);
                    if (timeUp(deadline)) break;
                    stats.tested++;
                    engineFault = null;
                    if (deepTest(cfg, settings, stats) != null) { stats.passed++; results.add(cfg); }
                    if (results.size() >= settings.maxResults) break;
                }
            } else {
                for (Models.Cfg cfg : batch) {
                    stats.tested++;
                    if (cfg.passed) { stats.passed++; results.add(cfg); }
                }
            }
            done = end;
            report(p, results.size() + " verified so far…", done, deep);
        }
        return results;
    }

    /**
     * One Xray instance, one local HTTP inbound per config. Every probe for every config in the
     * batch then runs concurrently, capped by VERIFY_LANES so a batch of 10 does not open 60
     * sockets at once on a mobile radio.
     */
    /** Set when libXray refused to start a proxy, so the run can explain itself. */
    private String engineFault;
    private int aliveCount;

    private boolean runBatch(List<Models.Cfg> batch, Models.Settings settings,
                             List<Models.Site> sites, VerifyStats stats) {
        List<Integer> ports = freePorts(batch.size());
        List<Map<String, Object>> outbounds = new ArrayList<>();
        for (Models.Cfg cfg : batch) outbounds.add(cfg.outbound);
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(2, sites.size() + 3), r -> {
            Thread t = new Thread(r, "rayfinder-verify");
            t.setDaemon(true);
            return t;
        });
        ExecutorService lanes = Executors.newFixedThreadPool(VERIFY_LANES, r -> {
            Thread t = new Thread(r, "rayfinder-verify-lane");
            t.setDaemon(true);
            return t;
        });
        try {
            Xray.runHttpProxy(xray, outbounds, ports);
            if (!probeInbounds(ports)) {
                // The instance started but serves no traffic (e.g. a port clash on the device).
                // Without this check the whole batch would silently time out and every config in
                // it would be counted as "xray rejected".
                engineFault = "the local proxy did not answer after starting";
                return false;
            }
            List<Future<?>> work = new ArrayList<>();
            for (int i = 0; i < batch.size(); i++) {
                final Models.Cfg cfg = batch.get(i);
                final Proxy proxy = new Proxy(Proxy.Type.HTTP,
                    new InetSocketAddress("127.0.0.1", ports.get(i)));
                work.add(lanes.submit(() -> {
                    verifyThrough(proxy, cfg, settings, sites, stats, pool);
                    return null;
                }));
            }
            for (Future<?> f : work) {
                try { f.get(); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); return true; }
                catch (Exception ignored) { /* counted per config */ }
            }
            return true;
        } catch (Exception e) {
            // Could not start the combined instance: let the caller retry one by one.
            engineFault = e.getMessage() == null ? e.toString() : e.getMessage();
            return false;
        } finally {
            pool.shutdownNow();
            lanes.shutdownNow();
            Xray.stop(xray);
        }
    }

    /**
     * Confirms the local proxy is actually accepting connections before the batch spends
     * seconds per config on it. Retries briefly because Xray binds its inbounds asynchronously.
     */
    private static boolean probeInbounds(List<Integer> ports) {
        int sample = Math.min(2, ports.size());
        for (int attempt = 0; attempt < 10; attempt++) {
            boolean all = true;
            for (int i = 0; i < sample; i++) {
                try (Socket socket = new Socket()) {
                    socket.connect(new InetSocketAddress("127.0.0.1", ports.get(i)), 250);
                } catch (Exception e) {
                    all = false;
                    break;
                }
            }
            if (all) return true;
            try { Thread.sleep(60); } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    /** The quality gates for one config, through the shared instance's own local port. */
    private void verifyThrough(Proxy proxy, Models.Cfg cfg, Models.Settings settings,
                               List<Models.Site> sites, VerifyStats stats, ExecutorService pool) {
        try {
            Future<Boolean> primary = pool.submit(() -> check204(proxy, Models.PING_URL));
            Future<Boolean> alternate = pool.submit(() -> check204(proxy, Models.PING_URL_ALT));
            if (!get(primary, false) && !get(alternate, false)) {
                synchronized (stats) { stats.http++; }
                return;
            }

            Future<Double> speedFuture = pool.submit(() -> speed(proxy, stats));
            List<Future<String>> siteFutures = new ArrayList<>();
            for (Models.Site site : sites) {
                siteFutures.add(pool.submit(() -> siteReachable(proxy, site) ? site.key : null));
            }
            List<String> ok = new ArrayList<>();
            for (Future<String> f : siteFutures) {
                String key = get(f, null);
                if (key != null) ok.add(key);
            }
            Double speed = speedGate(proxy, speedFuture, settings, stats);
            if (speed == null) return;
            if (settings.requireStability && !check204(proxy, Models.PING_URL_HTTPS)) {
                synchronized (stats) { stats.recheck++; }
                return;
            }
            if (ok.size() < settings.minSitesOk) {
                // Site checks run while the speed download is competing for the same tunnel, so a
                // working config can miss a site purely from contention. One calm retry, now that
                // nothing else is running, before the config is discarded. Measured on real
                // configs, this returned 1-2 sites on configs the first pass scored 0.
                List<String> second = new ArrayList<>();
                for (Models.Site site : sites) {
                    if (ok.contains(site.key)) continue;
                    if (siteReachable(proxy, site)) second.add(site.key);
                }
                if (!second.isEmpty()) {
                    ok.addAll(second);
                    synchronized (stats) { stats.sitesUnstable++; }
                }
            }
            if (ok.size() < settings.minSitesOk) {
                synchronized (stats) { stats.sites++; if (ok.isEmpty()) stats.open++; }
                return;
            }
            cfg.speedKbps = speed;
            synchronized (cfg) {
                cfg.sitesOk.clear();
                cfg.sitesOk.addAll(ok);
            }
            cfg.passed = true;
        } catch (Exception e) {
            synchronized (stats) { stats.xray++; }
        }
    }

    /**
     * A batch needs N DISTINCT ports. Repeatedly asking the OS for a free port could hand out
     * the same number twice (the socket is closed before the caller uses it), which would build
     * an Xray config with two inbounds on one port.
     */
    private static List<Integer> freePorts(int n) {
        List<Integer> ports = new ArrayList<>(n);
        Set<Integer> used = new HashSet<>();
        for (int i = 0; i < n; i++) {
            int port = -1;
            for (int attempt = 0; attempt < 50 && port < 0; attempt++) {
                try (ServerSocket socket = new ServerSocket(0)) {
                    int candidate = socket.getLocalPort();
                    if (!used.contains(candidate)) port = candidate;
                } catch (Exception ignored) {
                    // fall through to the sweep below
                }
            }
            if (port < 0) {
                for (int candidate = 18100 + i; candidate < 60000; candidate += 7) {
                    if (!used.contains(candidate)) { port = candidate; break; }
                }
            }
            if (port < 0) port = 18100 + i;
            used.add(port);
            ports.add(port);
        }
        return ports;
    }

    /**
     * Runs every probe for one config concurrently through the same Xray instance.
     * Before this, the two 204 checks, speed test and five site checks were strictly sequential —
     * the single biggest reason a scan took 10-15 minutes.
     */
    private Models.Cfg deepTest(Models.Cfg cfg, Models.Settings settings, VerifyStats stats) {
        int port = 0;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        } catch (Exception ignored) {
            port = 18080 + (int) (Math.random() * 40000);
        }
        Proxy proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port));
        List<Models.Site> sites = Models.effectiveSites(settings);
        // One config needs sites + 2 probes at once, not sites + 3: the extra thread only
        // competed with the sockets it was waiting on.
        ExecutorService pool = Executors.newFixedThreadPool(sites.size() + 2, r -> {
            Thread t = new Thread(r, "rayfinder-verify");
            t.setDaemon(true);
            return t;
        });
        try {
            Xray.runHttpProxy(xray, cfg.outbound, port);

            // Your Python agent does NOT require a separate gstatic 204 when the HTTPS
            // speed download is enabled — that download already proves TLS works.
            // Keeping both checks here was throwing away many otherwise-good configs.
            Future<Boolean> primary = pool.submit(() -> check204(proxy, Models.PING_URL));
            Future<Boolean> alternate = pool.submit(() -> check204(proxy, Models.PING_URL_ALT));
            if (!get(primary, false) && !get(alternate, false)) { stats.http++; return null; }

            Future<Double> speedFuture = pool.submit(() -> speed(proxy, stats));
            List<Future<String>> siteFutures = new ArrayList<>();
            for (Models.Site site : sites) {
                siteFutures.add(pool.submit(() -> siteReachable(proxy, site) ? site.key : null));
            }
            for (Future<String> f : siteFutures) {
                String key = get(f, null);
                if (key != null) cfg.sitesOk.add(key);
            }
            Double speed = speedGate(proxy, speedFuture, settings, stats);
            if (speed == null) return null;
            cfg.speedKbps = speed;
            // Optional extra check for flaky configs; off by default so it cannot cause 0 results.
            if (settings.requireStability && !check204(proxy, Models.PING_URL_HTTPS)) {
                stats.recheck++;
                return null;
            }
            if (cfg.sitesOk.size() < settings.minSitesOk) { stats.sites++; return null; }
            return cfg;
        } catch (Exception e) {
            stats.xray++;
            if (engineFault == null) {
                engineFault = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            return null;
        } finally {
            pool.shutdownNow();
            Xray.stop(xray);
        }
    }

    private static <T> T get(Future<T> future, T fallback) {
        try { return future.get(); }
        catch (Exception e) { return fallback; }
    }

    private static URLConnection open(Proxy proxy, String url, int timeout) throws Exception {
        URLConnection c = new URL(url).openConnection(proxy);
        c.setConnectTimeout(timeout);
        c.setReadTimeout(timeout);
        c.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/124 Mobile Safari/537.36");
        return c;
    }

    private static boolean check204(Proxy proxy, String url) {
        try {
            URLConnection c = open(proxy, url, 6000);
            int code = ((java.net.HttpURLConnection) c).getResponseCode();
            InputStream in = code < 400 ? c.getInputStream() : ((java.net.HttpURLConnection) c).getErrorStream();
            boolean empty = true;
            if (in != null) empty = in.read() == -1; // a hijacked 204 with a body is not a real 204
            closeQuietly(in);
            ((java.net.HttpURLConnection) c).disconnect();
            return code == 204 && empty;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean siteReachable(Proxy proxy, Models.Site site) {
        try {
            java.net.HttpURLConnection c = (java.net.HttpURLConnection) open(proxy, site.url, 5000);
            int code = c.getResponseCode();
            InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
            if (in == null) return false;
            byte[] buf = new byte[8192];
            StringBuilder body = new StringBuilder();
            int total = 0, n;
            while (total < 16384 && (n = in.read(buf)) > 0) {
                body.append(new String(buf, 0, n, StandardCharsets.UTF_8));
                total += n;
            }
            closeQuietly(in);
            c.disconnect();
            return code == 200 && body.toString().toLowerCase(Locale.ROOT).contains(site.match.toLowerCase(Locale.ROOT));
        } catch (Exception e) {
            return false;
        }
    }

    /** The download must deliver this much before its rate means anything. */
    private static final int MIN_SPEED_BYTES = 30000;
    /** How much of the download the rate is computed over. */
    private static final int SPEED_WINDOW_BYTES = 100000;

    /** One reading of the download: its rate (null if unusable) and how much actually arrived. */
    static final class Sample {
        final Double kbps;
        final int bytes;
        Sample(Double kbps, int bytes) { this.kbps = kbps; this.bytes = bytes; }
        /** A window that stalls before MIN_SPEED_BYTES says nothing about the server's speed. */
        boolean truncated() { return bytes < SPEED_WINDOW_BYTES; }
    }

    /**
     * Measures throughput through the proxy, and refuses to let one unlucky sample decide.
     *
     * The clock deliberately starts AFTER getResponseCode() returns, i.e. after the tunnel is
     * established: timing used to include the DNS + TCP + TLS handshake, so a 4,500 kbps config
     * reported 880 kbps.
     *
     * Measured on 24 real alive configs, a single 100 KB window is too noisy to gate on:
     *   same config, 5 windows in a row: 4x-18x spread; some windows stalled and delivered
     *   0 bytes, others delivered 100 KB at full rate seconds later.
     *   2,089 -> 6,020 kbps, 1,577 -> 5,988, 1,829 -> 6,817, 356 -> 1,125 on the second window.
     * A user who raises the gate to 500 kbps therefore rejected servers that sustain thousands,
     * which is why almost everything was rejected at "speed".
     *
     * So: take a second window when the first one stalled, and keep the BETTER of the two. That
     * cannot invent speed a server does not have — a slow server reads slow both times — and it
     * measured 21->22/24 passing at 200 kbps and 16->18/24 at 500 kbps, i.e. it recovers real
     * servers instead of relaxing the gate. The cost is one extra download (~0.2-1s) for the
     * minority of configs whose first window stalls or bursts.
     */
    private static Double speed(Proxy proxy, VerifyStats stats) {
        Sample first = speedWindow(proxy);
        if (!first.truncated() && first.kbps != null) return first.kbps;
        Sample second = speedWindow(proxy);
        if (stats != null) {
            synchronized (stats) { stats.speedRetried++; }
        }
        return better(first.kbps, second.kbps);
    }

    /**
     * The speed gate, with one clean re-measurement before a config is thrown away.
     *
     * The first sample is taken while this config's site checks are still running, so it is the
     * most contended reading the app ever takes (measured 0.22x-0.8x of the same config measured
     * alone on real servers). By the time we get here those checks have finished, so a second
     * reading is taken with nothing else running. Only the best of the two is kept, so this can
     * rescue a working server but can never credit a slow one with speed it does not have.
     */
    private static Double speedGate(Proxy proxy, Future<Double> parallel, Models.Settings settings,
                                    VerifyStats stats) {
        Double measured = get(parallel, null);
        if (measured != null && measured >= settings.minSpeedKbps) return measured;

        Double again = speed(proxy, stats);
        Double best = better(measured, again);
        if (best != null && best >= settings.minSpeedKbps) {
            synchronized (stats) { stats.speedRescued++; }
            return best;
        }
        synchronized (stats) {
            stats.speed++;
            if (best == null) stats.noSpeedSample++;
        }
        return null;
    }

    static Double better(Double a, Double b) {
        if (a == null) return b;
        if (b == null) return a;
        return Math.max(a, b);
    }

    private static Sample speedWindow(Proxy proxy) {
        try {
            java.net.HttpURLConnection c = (java.net.HttpURLConnection) open(proxy, Models.SPEED_URL, 8000);
            int code = c.getResponseCode();
            if (code != 200) return new Sample(null, 0);
            InputStream in = c.getInputStream();
            byte[] buf = new byte[8192];
            int total = 0, n;
            long start = System.nanoTime();
            while (total < SPEED_WINDOW_BYTES && (n = in.read(buf)) > 0) total += n;
            double seconds = (System.nanoTime() - start) / 1e9;
            closeQuietly(in);
            c.disconnect();
            if (total < MIN_SPEED_BYTES || seconds <= 0) return new Sample(null, total);
            return new Sample((total * 8) / seconds / 1000.0, total);
        } catch (Exception e) {
            return new Sample(null, 0);
        }
    }

    private static void closeQuietly(InputStream in) {
        if (in == null) return;
        try { in.close(); } catch (Exception ignored) {}
    }
}
