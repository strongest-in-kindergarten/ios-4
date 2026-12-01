# CONTEXT — what the new chat cannot know

Facts only. Every number was measured on the Android project; none are estimates.

---

## 1. What the app is

A finder for working free proxy configs. Input: public GitHub lists of `vmess://`, `vless://`,
`trojan://`, `ss://` links. Output: a short list of configs that actually carry traffic, each with a
measured ping, speed and set of sites it can open.

It is a **funnel**. Each stage must be cheaper per item than the next stage and must throw away as
much as possible.

```
116,195 links
   ↓  parse + dedupe + safety
 31,123 servers
   ↓  rank + cap to budget
 12,000 candidates
   ↓  TCP connect check
  6,781 reachable
   ↓  fast probe (4 s timeout)
  4,500 alive
   ↓  real traffic test
     29 working (0.64% of those tested)
   ↓  re-verify
     13 shown
```

The hit rate is genuinely this low. Do not treat a low yield as a bug; treat an *unexplained* low
yield as a bug.

---

## 2. The constants, and why each one is what it is

| constant | value | why — measured |
|---|---|---|
| probe timeout | **4 s** | at 4 s: 79 configs/min. At 1-2 s: **zero** alive configs; retrying misses recovered only 41-48 of 50 |
| probe lanes | **4** | 1/2/4/8 lanes measured 77/75/81/82 configs/min — the core works one core at a time |
| ping batch size | **5** | hard limit of the libXray `pingBatch` API, not a choice |
| verify batch | **10** | tunnels per shared instance; enough to amortise start-up, few enough for a mobile radio |
| verify lanes | **2** | caps concurrent verification so a 10-config batch does not open ~60 sockets at once |
| per-config verify cost | **0.60 s** | batched. One-at-a-time was 1.32 s, of which ~0.7 s was start/stop overhead → 2.18x win |
| scan window | **20 min** | hard deadline checked in every loop; ~1,550 configs at 79/min |
| probe budget default | **2,000** | a ceiling, not a promise — the clock stops the scan first |
| min speed | **200 kbps** | single 100 KB windows are 4x-18x noisy; the gate re-measures once before rejecting |
| speed sample floor | **30 KB** | a window that stalls before 30 KB produced no rate at all — "no sample", not "slow" |
| speed window | **100 KB** | download size the rate is computed over |
| min sites OK | **1** | of 5 |
| failed cooldown | **6 h** | a config that failed the traffic test is ranked last for 6 h |
| geo lookup | **1 per address, 8 threads, 6 s pass budget** | 120 addresses in 1.0 s measured; IP literals only, so hostnames are resolved first |
| blocklist TTL | **24 h** | 71 KB of text, cached separately from settings |
| DNS cache TTL | **30 min** | per run, avoids resolving the same host repeatedly |
| Base64 unwrap depth | **3** | bounded; unbounded recursion blew the 1 MB Android thread stack |
| source max download | **8 MB** | |

---

## 3. The pipeline, stage by stage

1. **Fetch** 15 GitHub raw URLs, with jsDelivr/fastly/gcore mirrors as fallback (raw.githubusercontent
   is throttled or blocked in many places). A source can be plain text, Base64, or Base64 of Base64.
2. **Extract** with one regex and a negative lookbehind so `xxvless://` is not a link.
3. **Parse** each link into an Xray outbound JSON object. This is the fiddliest and most valuable code.
4. **Dedupe** by `endpointKey()` — a canonicalised hash of the outbound, not the link string, because
   the same server can appear in four lists with different formatting.
5. **Safety**: reject private/loopback/link-local IPs, blocklisted CIDR ranges, unencrypted, and
   configs that ask to skip TLS verification.
6. **Interleave by source** (weighted round-robin) so a 12,000-line list cannot crowd out a 200-line
   list that is 95% alive. Weight: position 0-2 → 3x, 3-5 → 2x, rest → 1x, plus two pinned exceptions
   (the largest list pinned to 2x; the Iran bundle pinned to 1x because it is weak from outside Iran).
   **Measured effect: probed configs that proved able to carry real traffic went 38.7% → 56-64%.**
7. **Rank**: 0 never-tested, 1 seen, 2 failed in the last 6 h (v2.22 collapsed the two
   user-mark buckets, since the ✓/✗ buttons that fed them were removed).
8. **Cap** to the probe budget.
9. **DNS vet** the shortlist: a hostname must not smuggle a private IP past the string check.
10. **TCP precheck** (50 threads): bare `Socket.connect`. Filters dead servers for milliseconds each.
11. **Fast probe** via the core's pingBatch: 5 configs per call, 4 lanes, 4 s timeout.
12. **Verify** alive configs in batches of 10 through one shared instance with N inbounds.
13. **Return** the passed configs, trimmed to `maxResults` (default 30).

Every stage has a **fallback when it removes everything**, because an empty result there almost always
means the device's network is broken, not that every config is bad:

- DNS removes everything → continue with string-level checks only.
- TCP finds nothing → continue with the full shortlist.
- A verify batch fails to start → retry once → fall back to one-at-a-time → if the engine never
  started at all, throw a named error, because "0 working" and "your device could not start the
  engine" are different problems.

---

## 4. The verification gates, in order

For each alive config:

1. **HTTP 204** on `http://cp.cloudflare.com/generate_204` **or** `http://www.gstatic.com/generate_204`,
   raced in parallel (a provider refusing Cloudflare is not a dead server). The 204 must also have an
   **empty body** — a hijacked "204" with a body is an interceptor, not a tunnel.
2. **Speed**: download 100 KB through the tunnel. The clock starts **after** `getResponseCode()`
   returns, i.e. after DNS + TCP + TLS. Timing used to include the handshake, so a 4,500 kbps config
   reported 880 kbps.
3. **Sites**: 5 sites (YouTube, Instagram, Twitch, AI Studio, GitHub). Each needs HTTP 200 *and* a
   known word in the first 16 KB. The word match is what stops a captive portal counting as success.
4. **Optional stability re-check** (off by default): one more HTTPS 204 after everything. Off by
   default so a new gate cannot silently cause zero results.

**Site gate retry**: the site checks run while the speed download competes for the same tunnel, so a
working config can miss a site from contention alone. One calm retry with nothing else running, on the
sites that failed. Measured: returned 1-2 sites on configs the first pass scored 0.

---

## 5. Batching the core — the biggest performance decision

Naive: start the core per config, test, stop. Measured 1.32 s/config, of which ~0.7 s was overhead.

Batched: **one instance, N HTTP inbounds on N distinct local ports, N routing rules binding inbound i
→ outbound i.** The test client talks to `127.0.0.1:port_i`. Measured 0.60 s/config, no loss of
accuracy — batched runs agreed with each other 10/10, repeated one-at-a-time runs only 9/10 (the
difference is the free servers' own flakiness).

Three details that must survive the port:

- **N distinct ports.** Asking the OS for a free port repeatedly can return the same number twice (the
  probe socket is closed before the port is used), which builds a config with two inbounds on one
  port. Collect them into a set and have a deterministic fallback sweep.
- **Probe the inbounds before trusting the batch.** Connect to the local ports with a short retry,
  because the core binds asynchronously. Without this, a port clash made every config in the batch
  time out and be counted as "core rejected" — which reads like "all these servers are dead".
- **Clear the engine-fault state per config** in the one-at-a-time fallback, so one config the core
  dislikes cannot abort the batch.

---

## 5b. Two features added after the original handoff (v2.22-v2.24)

**The country badge (`Geo.java`).** Each result carries a two-letter country code, looked up after
the scan finishes (never inside the scan loop) with a bounded pass: 8 threads, 6-second total budget,
cached per address, 1 lookup per server.

Measured before it was designed: across **41,032 real config names**, only **2.8%** carry any country
(2.7% an emoji flag, 0.1% a bare code). So the flag could NOT be read from the config's own name -
97 cards in 100 would be blank. It must come from the address.

Lookup endpoint: `https://ipinfo.io/<ip>/country`, which returns two letters. Measured 120 addresses
in 1.0 s. It accepts **IP addresses only** (a hostname returns HTTP 404), so hostnames are resolved
first; 68.5% of real hosts are already IPv4 literals. IPv6 literals are passed straight through (the
service handles them).

Three bugs were found here after shipping, worth not repeating:
- An IPv6 literal was being run through the IPv4 test, failing, then cached as "unknown" forever.
- A *network failure* was cached as "no country" — so one bad pass blanked flags for the session.
  A failed lookup must return un-cached and be retried.
- Saved results from an older version had no country and nothing filled them in until the next scan.
  There is a one-time backfill on launch.

**The export name (`Rename.java`).** See `CONTRACTS.md` section 9. This is the user-visible feature:
the site tags and country flag are written into the *link* (fragment for vless/trojan/ss, `ps` for
vmess) so the VPN client shows `YT · TWITCH DE 🇩🇪` instead of whatever the source list called it.
It happens at export only; the stored link is never modified.

Also removed in v2.22: the per-card "✓ Works / ✗ Dead" buttons, the `status` field, the persisted
`statuses` map, and two of the five rank buckets. Configs are not user-markable any more. The rank is
now **0 never-tested, 1 seen, 2 failed in the last 6 h**. Do not port the old field.

## 6. Bugs already found and fixed — do not reintroduce

**a) The probe loop that quit after one batch.** During a refactor a `return` was left at the end of
each lane worker's loop body. Every lane probed exactly one 5-config batch and quit: with 4 lanes,
20 configs per scan regardless of the budget — while the log still said "probing 2000". Result: runs
with zero configs. Proven with a dry run against a stub engine: 20 of 60 before, 60 of 60 after.
The regression test checks the *contract* ("4 lanes consume the whole budget, 200/200"), not the
individual step, because the individual step was correct.

**b) Settings fallbacks conflating "absent" with "explicit".** A missing `minSpeedKbps` key fell back
to 500 instead of the documented 200, silently re-imposing a strict gate on every upgraded install.
Rule: a key that is absent because it is old gets the *current default*; a key that is present is
never overridden. A separate migration handles the one old default that must change.

**c) Unbounded Base64 recursion.** Overflowed the 1 MB Android thread stack
(`stack size 1043KB error`). Bounded to 3 levels and 4 MB input.

**d) Invalid ports silently defaulted to 443.** `host:`, `host:0`, `host:99999` produced configs
pointing at a port the server does not listen on. Such a config can never work — reject at parse time.

**e) Quadratic interleave.** `list.remove(0)` on an `ArrayList` shifts every remaining element; that
stage was quadratic on a 7,000-item pool. Now a per-bucket cursor.

**f) `rank()` recomputed ~2x per comparison.** Each call was a set lookup plus a map lookup on a
7,000-item list. Fixed with a cache plus decorate-sort-undecorate.

**g) The default source list aliased shared state.** `Settings.fromMap` assigned `DEFAULT_SOURCES`
directly, so the UI editing one install's list mutated the shared constant. Always copy.

**h) Verification was capped at `maxResults`.** Only the 30 fastest alive configs were ever really
tested, so the app was several times tighter than the reference script with no setting to change it.
Now every alive config is verified best-first while the clock allows, and the final list is trimmed to
`maxResults`.

---

## 7. Two anti-patterns from this project's history

**Never quote an implausible measurement.** A benchmark once reported 40 configs in 0.5 s — a 5,000x
speedup over the shared-instance mode. It was not a discovery; the harness had swallowed its own
errors and every config failed instantly. Rule: a surprising number is a bug report about your
measuring tool until proven otherwise.

**Never widen a gate to raise yield.** It is always possible to return more configs by testing less.
That is not a fix, it is a different product.

---

## 8. App-vs-desktop architecture (context for performance questions)

The reference Python script on a PC runs **one OS process per config** (55 at a time) and reaches
~450 configs/min at 0.13 s each. The phone runs **one in-process core with 2 verify lanes** and
reaches ~79 configs/min at 0.60 s. The gap is architectural — 55 processes' worth of real parallelism
versus one core that cannot be started twice in one process (adding lanes measured 77/75/81/82
configs/min at 1/2/4/8). iOS has the same constraint for the same reason.

The honest answer to "why is it slower" is: fewer parallel units, deeper gates, a 20-minute clock,
phone thermals, and a mobile radio. Not a bug.

---

## 9. Test suite

`test/CoreTest.java` is a plain `main()` — no JUnit, no emulator — with **127 passing assertions**
covering: JSON, parsing for every protocol shape (VLESS TLS, VLESS WS with Host/path/SNI, REALITY,
gRPC, legacy Base64 VMess, the mislabelled-`ss://` case), invalid-port rejection, Base64 subscription
unwrapping, safety filters and CIDR matching, endpoint-key dedupe, source weighting and interleaving,
probe-budget consumption, failure-cooldown ranking, and settings round-tripping including the absent-key
fallbacks.

Port these assertions faithfully. They are cheap and they caught most of the bugs above.

Run them (Android project, desktop JVM):

```bash
javac -encoding UTF-8 -d /tmp/tb app/src/main/java/com/rayfinder/java/{Json,Models,Parser,Safety,Scanner,Sources,Xray,Diagnostics}.java test/CoreTest.java
java -cp /tmp/tb com.rayfinder.java.CoreTest
```

Note: `-encoding UTF-8` is required — the sources contain em dashes and the default charset will
refuse them.
