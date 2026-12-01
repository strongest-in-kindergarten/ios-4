# START HERE

You are being handed a working Android app (~3,700 lines of Java) and asked to build the iOS
version. Read this page, then `PROMPT.md`, then `CONTEXT.md`.

---

## What is in this bundle

```
START_HERE.md          ← you are here
PROMPT.md              ← the prompt to give the new chat
CONTEXT.md             ← every measured number, and 8 bugs already paid for
CONTRACTS.md           ← data shapes + the 4-method core API
HOW_IT_WORKS.md        ← the long teaching document (the "why" behind every decision)
HANDOFF_FILES.txt      ← what to attach and what to skip, as a checklist

source/                ← the Android code. THIS IS THE SPECIFICATION.
  Json.java            223    JSON parse/stringify
  Models.java          479    sources, weights, Settings, Cfg, Site
  Sources.java         304    fetch, mirrors, Base64 unwrap/encode, link extraction
  Parser.java          399    link -> Xray outbound JSON
  Safety.java          353    private IPs, CIDR blocklist, DNS vetting, dedupe key
  Xray.java            152    typed wrapper over the core's one `invoke` call
  Scanner.java        1085    the whole pipeline
  Geo.java             238    server country lookup for the flag
  Rename.java          166    writes the site tags + flag into the exported link's NAME
  Diagnostics.java     146    offline self-checks

test/
  CoreTest.java        153 assertions, plain main(), no framework
  fixtures/            blocklist.txt, iran.txt - real data the tests assert against
```

The eight `source/*.java` files (everything except `CoreTest.java`) have **zero Android imports**.
They compile and run on a desktop JVM. That is deliberate and it is why this port is tractable:
they are the complete domain logic, and they are the specification.

---

## The 60-second version of what the app does

Free proxy configs are published in bulk on GitHub. Almost all are dead.

```
116,195 links → 31,123 servers → 1,550 probed → 4,500 alive → 29 working → 13 shown
```

It is a funnel. Each stage is cheaper per item than the next and throws away as much as it can:
parse → safety → rank → TCP check → fast probe (4 s) → real traffic test (204, 100 KB speed
download, 5 site checks).

**The number that matters: 0.64% of real-tested configs work.** A low yield is normal. An
*unexplained* low yield is a bug.

---

## How to use this bundle

**Option A — hand the whole folder over.** Give the new chat the folder (or `rayfinder-ios-spec.zip`)
and paste the block from `PROMPT.md`. That is the simplest path and the one I recommend.

**Option B — attach selectively.** If the chat has a file limit, attach in this order:
`source/Scanner.java`, `source/Parser.java`, `source/Rename.java`, `CONTEXT.md`, `PROMPT.md`, then
the rest of `source/`. `Scanner.java` and `Parser.java` carry ~80% of the hard-won knowledge, and
`Rename.java` is the feature the user actually sees in their VPN client.

**Verify the port compiles before trusting it.** The bundle is self-testing — the new chat should be
able to reproduce this exactly (it is the reference the Android project uses):

```bash
javac -encoding UTF-8 -d /tmp/out source/*.java test/CoreTest.java
java -cp /tmp/out com.rayfinder.java.CoreTest      # must print: ALL CORE TESTS PASSED (153)
```

That suite is the specification's answer key. If the Swift port has an equivalent set of assertions
passing, the port is faithful. Ask for it explicitly.

Either way, paste the prompt from `PROMPT.md` — it is written to make the new chat
**port faithfully rather than redesign**, and to make it build in a fixed order (pure Swift + tests
before any networking).

---

## The three decisions to settle before code gets written

Detail is in `PROMPT.md`. Short version:

1. **Which Go core.** Android bundles `libXray.aar`; iOS needs a static `.xcframework`. Either find
   a libXray iOS build, `gomobile bind` the Go core yourself, or use sing-box's official iOS SDK.
   Only `Xray.java` changes — but this is the biggest unknown in the estimate.
2. **Tester or tunnel.** The app is a *finder*: it tests configs and hands you links. That needs no
   entitlement. Tunnelling the whole device needs a Network Extension, a paid account, and carries
   real App Store review risk in this category. **Build the finder first.**
3. **Store or sideload.** For personal use, sideloading avoids every entitlement and review question.

---

## Five rules to carry over verbatim

0. **The display name goes in the LINK, not in the app's UI.** The user's VPN client shows the
   remark carried by the link itself: the `#fragment` for vless/trojan/ss, the `ps` field inside the
   Base64 JSON for vmess. `Rename.java` writes it at export time. Percent-encode the fragment with
   `%20` for spaces (not `+`), and re-encode vmess without touching any other field - get either
   wrong and the link is corrupt. Full rules in `CONTRACTS.md` section 9.
1. **Never loosen a quality gate to raise the number of results.** Returning more configs by testing
   less is a different product.
2. **Only measured claims.** To change a constant, measure it and show the table.
3. **Every constant keeps the comment explaining the measurement behind it.** (4 s timeout because
   1–2 s returned *zero* alive; 4 lanes because 1/2/4/8 measured 77/75/81/82 configs/min; 200 kbps
   because single 100 KB windows are 4×–18× noisy.)
4. **A zero-result run must be diagnosable from the log.** Port the per-gate rejection counters.
5. **Batch the proxy core.** Starting it per config costs ~0.7 s of every 1.32 s. One instance with
   N inbounds and N routing rules is a 2.18× win — the single biggest performance decision here.

---

## What is NOT in this bundle, on purpose

- `libXray.aar` — 53 MB, Android-only, useless on iOS.
- `MainActivity.java` / `Store.java` — the Android UI and persistence layer. They are 900 lines of
  Java UI that would pull the new chat into reproducing a Java screen in Swift. `CONTRACTS.md`
  already summarises the only two things worth keeping from them: the progress/control interfaces
  and the JSON state shape. Ask for them later if the new chat needs the wiring detail.
- `app/build/`, `.gradle/` — build output.
- `fixtures/top100.txt` (26 KB) — only used by a test that is not in this bundle's suite.
