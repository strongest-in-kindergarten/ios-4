# How RayFinder works, from first principles

This is the "teach me" document. It explains what the app actually does, in the order it does it,
with the reason each decision was made. Every number here was measured on this project — they are
not estimates. Where a number is missing, the text says so.

Read it top to bottom once. Then use the code map at the end to go read the real thing.

---

## 0. The problem being solved

Free proxy configs are published in bulk: `vmess://`, `vless://`, `trojan://`, `ss://` links in
public GitHub repos. Almost all of them are dead. A list of 100,000 links typically contains a few
hundred servers that will carry real traffic on the day you look.

Finding them means **testing**, and testing is expensive: each candidate needs a network round trip,
and most round trips fail and cost you the full timeout.

So the whole app is a **filter**. Big messy set in at the top, small verified set out the bottom:

```
116,195 links
   ↓  parse + dedupe + safety
 31,123 servers
   ↓  rank + cap to budget
 12,000 candidates
   ↓  TCP connect check          (cheap, ~50ms each)
  6,781 reachable
   ↓  fast probe via Xray        (4s timeout)
  4,500 alive
   ↓  real traffic test          (expensive, ~0.6-1.3s each)
     29 working
   ↓  re-verify before showing
     13 shown
```

Those numbers are from a real PC run of the same pipeline. The app is the same funnel, sized for a
phone. Every stage exists to make the next stage cheaper.

**The core design rule:** each stage must be cheaper per item than the stage below it, and must
throw away as much as possible. If a stage is as expensive as the test below it, that stage is
pointless.

---

## 1. Sources — where the links come from

`Sources.java`, driven by `Models.DEFAULT_SOURCES`.

15 GitHub raw URLs. Each one is a text file full of share links, possibly a Base64 blob wrapping
more Base64.

Things that matter here:

**Mirrors.** `raw.githubusercontent.com` is blocked or throttled in a lot of places (including Iran,
where many of these lists are made). `Sources.mirrors()` rewrites a GitHub URL into four forms —
raw, `cdn.jsdelivr.net`, `fastly.jsdelivr.net`, `gcore.jsdelivr.net` — and tries them in order. Same
file, four CDNs.

**Bounded Base64 unwrapping.** A subscription is a Base64 blob that decodes to more links, sometimes
another Base64 blob. The code unwraps up to 3 levels, and caps input at 4 MB. This is bounded on
purpose: an earlier unbounded recursive version blew the 1 MB Android thread stack
(`stack size 1043KB error`).

**Extraction.** One compiled regex pulls out link-shaped tokens:

```java
(?<![A-Za-z0-9+.\-])(?:vmess|vless|trojan|ss)://[^\s"'<>]+
```

The lookbehind is the interesting part: it says "not preceded by a letter or digit", so
`xxvless://` is not treated as a link.

**Weighting.** Not all lists are equal, and the probe budget is finite. `Models.sourceWeight()`
gives position 0-2 weight 3, position 3-5 weight 2, everything else weight 1, then
`Scanner.interleaveBySource()` does a weighted round-robin so a 12,000-line list cannot crowd out a
200-line list that is 95% alive.

Two sources are *pinned* rather than positional, and the comment in the code says why: 10Dream is
the single largest list (11,885 links → 4,820 servers) so it gets 2x even though its position says
1x; morpheusadam is Iran-focused and weak from outside Iran, so it stays at 1x despite size.

Measured effect of the interleave: the share of probed configs that proved able to carry real
traffic went from **38.7% to 56-64%**.

---

## 2. Parsing — turning a URL into an Xray outbound

`Parser.java`. This is the fiddliest code in the project and the most valuable.

A `vless://` link is a URI with a UUID, host, port, query params. An `ss://` link is often Base64 of
`method:password@host:port`. A `vmess://` link is Base64 JSON in one of several dialects.

The output of parsing is not a "config" — it is a **structured Xray outbound object** (a
`Map<String, Object>`), i.e. the exact JSON blob Xray expects:

```json
{
  "protocol": "vless",
  "settings": { "vnext": [{ "address": "1.2.3.4", "port": 443,
                            "users": [{ "id": "...", "encryption": "none", "flow": "xtls-rprx-vision" }] }] },
  "streamSettings": { "network": "tcp", "security": "reality",
                      "realitySettings": { "publicKey": "...", "serverName": "...", "shortId": "..." } }
}
```

Lessons baked into that file, each from a real failure:

- **A present-but-invalid port is an error, not a default.** `host:` or `host:99999` used to silently
  become 443, producing a config pointing at a port the server does not listen on. Such a config can
  never work — reject it at parse time instead of paying network cost to discover that.
- **`ss://` links are sometimes mislabelled.** Real lists contain REALITY/TLS VLESS links written
  with an `ss://` prefix. The parser detects the shape and routes them to the VLESS path.
- **Only fold case on the scheme.** Lowercasing a whole 3 KB link for every candidate was one of the
  most expensive things in the parse stage.

**Deduplication** happens here too. The key is not the link string — two different links can describe
the same server+credentials. `Safety.endpointKey()` canonicalises the outbound and hashes it, so the
same server arriving from four lists becomes one candidate.

---

## 3. Safety — refusing to test dangerous things

`Safety.java`. Cheap, string- and DNS-level checks that run before any network cost.

- **Private / loopback / link-local IPs** rejected. Configs pointing at `10.x`, `192.168.x`,
  `127.0.0.1`, `169.254.x` are either broken or an attempt to make your phone proxy to itself.
- **CIDR blocklist.** `BLOCKLIST_URL` is a threat-intel range list, cached for 24 hours (71 KB of
  text — stored under its own key, not inside the settings blob, because re-serialising it on the UI
  thread on every save was measurable). Ranges are parsed into a sorted `long[]` and searched with a
  binary search (`floorRange`).
- **DNS vetting with a hard fallback.** At the DNS stage a hostname must resolve, and must not resolve
  to a private address — otherwise a hostname is a trivial way to smuggle `127.0.0.1` past the string
  check. A per-run DNS memo (`beginRun()`) stops the same host being resolved repeatedly.
  **But:** if the DNS stage removes *everything*, that is far more likely to be the device's DNS
  being broken than 2,000 configs all being hostile. The code detects that and continues with
  string-level checks only. Safety measure fails → degrade, never → zero results.
- **`allowInsecure` / `allowUnencrypted`** are off by default: a config that asks Xray to skip
  certificate verification is rejected.

---

## 4. Ranking — spending a finite budget well

`Scanner.rank()` + `Models.Settings.seenIds` / `failedIds`.

The app cannot test 31,000 servers in 20 minutes. It tests ~1,550. So *which* 1,550 matters more
than almost anything else in the pipeline.

Rank buckets, best first:

| rank | meaning |
|---|---|
| 0 | never tested — unknown, could be gold |
| 1 | worked before (`knownStatuses` = works) |
| 2 | seen but unknown / failed a while ago |
| 3 | you marked it dead yourself |
| 4 | **failed the traffic test in the last 6 hours** |

Rank 4 is the one that took a while to get right. Without it, a server that failed every gate an hour
ago sits in the same bucket as one that has simply not been tested recently — so once the fresh pool
runs out, the budget goes back to servers already proven dead.

Simulated on a 5,000-server pool with a 2,000 budget:

| | run 1 | run 2 | run 3 | run 4 |
|---|---|---|---|---|
| new servers probed, before | 2000 | 2000 | 1000 | **0** |
| new servers probed, after | 2000 | 2000 | 2000 | 2000 |

Two performance details worth knowing, because they are the kind of thing that silently costs 30
seconds:

- `RANK_CACHE` + decorate-sort-undecorate: `rank()` was being recomputed ~2× per comparison, each
  call doing a set lookup and a map lookup, on a 7,000-item list.
- `interleaveBySource` uses a per-bucket cursor instead of `list.remove(0)` — `remove(0)` on an
  `ArrayList` shifts every remaining element, making that stage quadratic.

---

## 5. The cheap filters — TCP precheck

`Scanner.tcpFilter()`, 50 threads.

Before spending Xray time on a config, do a bare `Socket.connect(host, port, timeout)`. A dead
server fails this in milliseconds-to-4-seconds. Nothing about the proxy protocol is exercised — it
just answers "is anything listening".

Two things to notice:

1. **The result is a filter with a fallback.** If the TCP stage finds nothing at all, that means
   *your network* is blocking outbound TCP, not that every server is dead. The code detects the
   empty result and continues with the full list.
2. **It is not a guarantee.** A server can accept TCP and speak nothing useful. That is what the
   next stage is for.

---

## 6. The fast probe — Xray's `pingBatch`

`Xray.ping()` + the probe loop in `Scanner.run()`.

This is the heart of the app and where most of the engineering time went.

libXray exposes one JSON-in/JSON-out function, `invoke(requestJson)`. `Xray.java` is a thin typed
wrapper over it. The two calls that matter:

```
convertShareLinksToXrayJson  → links to outbounds
pingBatch                    → outbounds to (success, delayMs)
runXray / stopXray           → start and stop a proxy instance
```

`pingBatch` takes **at most 5 configs per call** and a timeout. That 5 is a hard library limit, not
a choice. It is also the single most important fact in the whole performance story:

> **Probing throughput is bounded by (5 configs × lanes) / timeout.**
> With a 4 s timeout and 4 lanes: 20 configs per 4 s ≈ 79 configs/min.

Which is why the 20-minute clock allows roughly **1,550 configs** per run, and why
`Settings.testCount` is a ceiling rather than a promise.

### The probe timeout is 4 seconds on purpose

Measured, not guessed:

- At 4 s: 79 configs/min, ~1,500 in the scan window.
- At 1-2 s: **zero** alive configs. Retrying the misses recovered only 41-48 of 50.

Most configs on a real shortlist are dead, so the timeout is what sets throughput — and cutting it
destroys recall. Trading a third of the results for speed is exactly the trade the gates must never
make.

### Why more lanes barely help

Measured: **77 / 75 / 81 / 82** configs/min at 1 / 2 / 4 / 8 lanes. The library works one core at a
time; extra Java threads just queue. The constant is kept at 4: a small gain, no extra risk, and the
UI stays responsive to Stop.

### The regression that caused "0 configs"

Worth studying, because it is the exact failure mode this kind of code invites.

Each lane worker loops: take the next 5 from an `AtomicInteger` cursor, ping them, record, repeat.
During a refactor a `return` was left at the end of the loop body. Each lane therefore probed
**exactly one batch and quit**. With 4 lanes that is 20 configs per scan, no matter what the budget
said — and the log still cheerfully said "probing 2000".

Proven with a dry run of the real `Scanner.run()` against a stub engine: **20 of 60** before,
**60 of 60** after. There is now a test asserting that a 4-lane, 5-per-batch loop consumes the whole
budget (200/200) and exceeds one batch per lane.

**The general lesson:** when a worker loop's exit condition is inside the loop, the compiler will
not tell you that you left the loop. Test the *throughput contract*, not the individual step.

### Probing marks what it touched

Before handing a batch to Xray, its ids are appended to `probedIds`. If the app is killed
mid-scan, those configs are still recorded as tested — so they do not get treated as "new" next run.

---

## 7. The real traffic test — and why batching matters

`Scanner.verifyAll()` / `runBatch()` / `verifyThrough()`.

A ping says "the server answered a proxy request once, fast". That is not the same as "you can
browse through it". The verification stage opens a real tunnel and does real work.

### The gates, in order

For each alive config:

1. **HTTP 204** on `cp.cloudflare.com/generate_204` **or** `gstatic.com/generate_204`.
   Two URLs, raced in parallel, because a provider that refuses Cloudflare is not a dead server.
   A 204 response must also have an **empty body** — a hijacked "204" with a body is a captive portal
   or an interceptor, not a tunnel.
2. **Speed**: a 100 KB download through the tunnel, with the clock started *after*
   `getResponseCode()` returns — i.e. after DNS + TCP + TLS. This detail alone was worth a lot:
   timing used to include the handshake, so a 4,500 kbps config reported 880 kbps.
3. **Site checks**: 5 sites (YouTube, Instagram, Twitch, AI Studio, GitHub) fetched through the
   tunnel, each requiring HTTP 200 *and* a known word in the first 16 KB of the body. That word
   match is what stops a captive portal or a block page from counting as "reachable".
4. **Optional stability re-check** (`requireStability`, off by default): one more HTTPS 204 after
   everything else. Off by default so a new gate cannot silently cause zero results.

### The speed gate is noisy, and the code admits it

Measured on 24 real alive configs, a single 100 KB window is too noisy to gate on:

- Same config, 5 windows in a row: **4×-18× spread**.
- Some windows delivered 0 bytes, others delivered 100 KB at full rate seconds later.
- Concrete pairs: 2,089 → 6,020 kbps; 1,577 → 5,988; 1,829 → 6,817; 356 → 1,125.

So `speedGate()` takes the sample, and re-measures once, calmly, before rejecting — and
`MIN_SPEED_BYTES = 30000` says a window that stalls before 30 KB produced no usable rate at all
(that is "no sample", not "slow"), so it must not be scored as a slow server.

A user who sets the gate to 500 kbps was previously rejecting servers that sustain thousands. That is
why the default is **200**.

### The batching insight — the single biggest speed win

Naively, you start an Xray instance per config, test it, stop it. Measured: **1.32 s per config**, of
which **~0.7 s was start/stop overhead**.

The fix: start **one** instance with **N inbounds**, each bound to its own local HTTP port, with a
routing rule binding inbound *i* to outbound *i*. The test client then just talks to
`127.0.0.1:port_i` and gets outbound *i*.

Result: **0.60 s per config (2.18×)**, with no loss of accuracy — batched runs agreed with each
other 10/10, while repeated one-at-a-time runs agreed only 9/10 (i.e. the difference is the free
servers' own flakiness, not the batching).

Three careful details in `runBatch()`:

- **`VERIFY_BATCH = 10`, `VERIFY_LANES = 2`.** Ten tunnels on a mobile radio at once is already a
  lot; the lanes cap keeps a 10-config batch from opening 60 sockets simultaneously.
- **`freePorts(n)` returns N distinct ports.** Asking the OS for a free port repeatedly can hand out
  the same number twice (the socket is closed before the caller uses it), which builds a config with
  two inbounds on one port. There is a deterministic sweep fallback.
- **`probeInbounds()` before trusting the batch.** Connect to the local ports first, retrying briefly
  because Xray binds asynchronously. Without it, a port clash made every config in the batch time out
  and get counted as "xray rejected" — a lie that reads like "all these servers are dead".

And a failure policy: if a batch cannot start, **retry once**, then fall back to one-at-a-time, and
clear `engineFault` per config. One bad config must not abort a batch. But if the engine never
started at all, the run throws with a message saying so — because "0 working configs" and "your
device could not start the engine" are completely different problems and the user must be able to
tell them apart.

### Every rejection is counted and named

`VerifyStats` tallies `http`, `https`, `speed`, `sites`, `xray`, plus `noSpeedSample`, `speedRetried`,
`speedRescued`, `sitesUnstable`. The scan prints which gate ate the configs. **A "0 results" run must
always be diagnosable from the log** — that is a design requirement, not a nicety, because the
alternative is guessing.

There is also a "calm retry" for the site gate: the 5 site checks run while the speed download is
competing for the same tunnel, so a working config can miss a site purely from contention. One retry
with nothing else running, on the sites that failed. Measured: it returned 1-2 sites on configs the
first pass scored 0.

---

## 8. The 20-minute clock, and the honest performance ceiling

`MAX_SCAN_MS = 20 * 60 * 1000`.

Everything is bounded by a deadline checked in every loop. The scan does not promise a number of
configs; it promises to stop.

The budget arithmetic that follows from the measurements:

- Probe: ~79 configs/min → ~1,550 configs in 20 minutes at 4 s timeouts and 4 lanes.
- Verify at ~0.60 s/config with 2 lanes: the alive subset takes the rest of the clock.

So `testCount` defaults to 2,000 and can be raised — raising it does not slow the scan down, it just
lets the clock be the only limit. The log says out loud when the budget, rather than the network, was
the limit ("only N servers were probed — raise Configs to probe"), because "I got 7 configs" and "it
only looked at 40 servers" are very different complaints.

### Why the PC script is faster, and what that teaches

Same pipeline, different architecture:

| | app | PC `agent.py` |
|---|---|---|
| parallel units | one Xray instance, 2 verify lanes | **55 OS processes**, one per config |
| configs/min | ~79 | ~450 |
| per-config cost | 0.60 s | 0.13 s |

The PC starts a separate `xray` process per config, so 55 cores' worth of work runs genuinely in
parallel. A phone cannot do that — each process is 30+ MB of RAM and the OS will kill you. Adding
verify lanes inside one process was measured as a dead end (77/75/81/82 configs/min at 1/2/4/8
lanes), because libXray can only be started once per process.

The honest conclusion: the gap is **architectural, not a bug**. The app answers it by testing each
config more thoroughly and by remembering what it has already disproven, so two runs give ~4,000
*different* servers instead of one run of 4,500 mostly-untested ones.

---

## 9. The Android layer

Deliberately thin, and this is a design decision worth copying.

**`Store.java`** — persistence over `SharedPreferences`, JSON inside a single string key.
The blocklist lives under its own key (71 KB, rarely changes, must not be re-serialised per save).
`load()` swallows all exceptions: a corrupt state file must never stop the app from starting.

**`MainActivity.java`** — UI and wiring only. Builds `Progress`/`Control` callbacks, runs the scan
on a background thread, prunes `failedIds` entries older than 6 hours before saving.

**The seams that make it testable** — and this is the part to steal for any port:

```java
public interface Invoker { String invoke(String requestJson) throws Exception; }  // Xray
public interface Progress { status / log / summary / probed / failed }             // Scanner → UI
public interface Control  { cancelled() / stopProbing() }                          // UI → Scanner
```

`Json`, `Models`, `Sources`, `Parser`, `Safety`, `Xray`, `Scanner` have **zero Android imports**, so
they compile and run on a desktop JVM. `test/CoreTest.java` is a plain `main()` with 153 assertions —
no JUnit, no emulator, no instrumentation. It runs in under two seconds:

```bash
javac -encoding UTF-8 -d /tmp/tb app/src/main/java/com/rayfinder/java/{Json,Models,Parser,Safety,Scanner,Sources,Xray,Diagnostics}.java test/CoreTest.java
java -cp /tmp/tb com.rayfinder.java.CoreTest
```

That is how a bug in the probe loop was found and proven fixed in minutes instead of by installing
APKs on a phone.

---

## 10. The engineering habits this project runs on

These are the transferable lessons. They cost nothing to adopt and they are most of the value here.

**1. Measure, then quote the number.**
Every constant in the code has a measured number next to it in a comment: 4 s timeout (vs 1-2 s →
zero), 4 lanes (77/75/81/82), 200 kbps (single windows are 4×-18× noisy), 20 minutes (79/min →
~1,550). When a number is not measured, the comment says so.

**2. Never loosen a gate to raise the yield.**
It is always possible to return more configs by testing less. That is not a fix, it is a different
product. When results dropped, the answer was to find the bug — and it was a bug.

**3. Distrust a measurement that is too good.**
An architecture benchmark reported 40 configs in 0.5 s, a 5,000× speedup. That was not a discovery;
it was a broken harness. A surprising number is a bug report about your measuring tool until proven
otherwise.

**4. Every fallback needs a reason, and most need a counter.**
"A failed batch is retried once." "A start failure throws a named error." "An empty TCP result falls
back to the full list." "A corrupt state file is ignored." Each one exists because the obvious
version produced a confusing zero.

**5. A zero must be diagnosable.**
If the run can return nothing, the log must say which gate ate what. `VerifyStats` exists for this.

**6. Test the contract, not the step.**
The probe bug passed every unit test of an individual batch. What it violated was "4 lanes consume
the whole budget" — so that is the test that now exists.

**7. Regression tests are named after the bug.**
"the probe stage is not limited to one batch per lane", "a settings blob with no speed key falls
back to 200 kbps". Six months later the name is the explanation.

**8. Migrations must distinguish "absent" from "explicit".**
A settings field that is missing because it is old must get the *current default*. A field that is
present must never be overridden. Conflating the two re-imposed a strict gate on every upgraded
install.

**9. Comment the why, and put the failed alternative in it.**
`// Kept at 4: a small gain, no extra risk` and `// 1-2 s timeouts returned ZERO alive configs` save
the next person (including future you) from re-running the experiment.

**10. Build the harness before the change.**
A dry run of the real scanner against a stub `Invoker`, on a fixed shortlist, is worth more than any
amount of reasoning about a race condition.

---

## 11. Code map

| file | lines | what it owns | portability |
|---|---|---|---|
| `Json.java` | 223 | hand-written JSON parse/stringify (`obj`, `arr`, `str`, `num`, `bool`) | pure |
| `Models.java` | 447 | sources, weights, urls, `Settings`, `Cfg`, `Site` | pure |
| `Sources.java` | 275 | fetch, mirrors, Base64 unwrap, extraction | pure |
| `Parser.java` | 399 | link → Xray outbound map | pure |
| `Safety.java` | 353 | private IPs, CIDR blocklist, DNS vetting, endpoint key | pure |
| `Xray.java` | 152 | typed wrapper over libXray `invoke` | pure |
| `Scanner.java` | 1085 | the whole pipeline | pure |
| `Geo.java` | 238 | server country lookup for the flag | pure |
| `Rename.java` | 166 | writes site tags + country into the exported link's name | pure |
| `Diagnostics.java` | 146 | offline self-checks | pure |
| `Store.java` | 99 | persistence | Android (`SharedPreferences`) |
| `MainActivity.java` | 824 | UI | Android |
| `test/CoreTest.java` | — | 153 assertions, plain `main()` | pure |

**The pure ten are ~3,490 lines and contain essentially all the domain logic.** That is the
transferable asset. A port to another platform rewrites `Store`, the UI, and the Xray binding — and
reuses everything else, including the test suite.

---

## 12. What actually goes wrong, ranked

If you build something like this, this is the order in which things will bite you:

1. **A loop that quits early** and looks like it worked (the 20-config bug). Log the counts at every
   stage boundary and compare them against expectations.
2. **A gate that is too strict** combined with a **sample that is too noisy** (the speed gate). Any
   gate built on a single measurement of a flaky quantity needs a retry and a "no sample" state.
3. **Start/stop overhead** dominating real work (0.7 s of 1.32 s). Batch anything that has a lifecycle.
4. **One shared resource started N times** (ports, engines, files). Make distinctness explicit.
5. **"Absent" vs "explicitly set"** in persisted settings. Always distinguish.
6. **A silent exception** swallowing the reason a batch failed. Count rejections by gate.
7. **Blocked mirrors.** The same file on four CDNs is free insurance.
8. **The OS killing your work.** Bound everything with a deadline and persist progress as you go.
