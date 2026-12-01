# RayFinder iOS — handoff prompt and file list

Four things in this folder:

| file | what it is |
|---|---|
| `PROMPT.md` | paste this into a fresh chat to start the iOS work |
| `CONTEXT.md` | everything the new chat cannot know: measured numbers, the bugs already paid for |
| `CONTRACTS.md` | the data shapes and interfaces the port must keep |
| `HANDOFF_FILES.txt` | exact list of files to drag into the new chat |

Read `CONTEXT.md` yourself once before pasting — it contains the hard-won facts (why the probe
timeout is 4 s, why lanes do not scale, why the speed gate re-measures) that a fresh model would
otherwise have to rediscover by burning your time.

---

## The three decisions you must make before starting

The iOS port is not a line-by-line translation. Three things are genuinely different, and picking
badly here costs weeks:

**1. Which core?** On Android the app bundles `libXray.aar` (XTLS/libXray, a Go core with a JNI
`invoke` API). iOS needs a Go core statically compiled for arm64 with an Objective-C/Swift bridge.
Options:
- **`libXray` for iOS** — check whether XTLS publishes an iOS framework; if it does not, you must
  build the Go core yourself with `gomobile bind`, which produces a `.xcframework`.
- **sing-box** — has an official iOS SDK and is App Store friendly.
- **`NEKit` / custom** — most work, least supported.
The good news: the pipeline logic does not care. `Xray.swift` is the only file that changes.

**2. How does traffic flow?** This is the big one and it is an App Store policy question, not a
technical one. Testing through a proxy in-process (an HTTP proxy on `127.0.0.1`, which is what the
Android app does) works inside your own app with no special entitlement. Actually *tunnelling the
device* requires a **Network Extension** provider (`NEPacketTunnelProvider`) plus the
`com.apple.developer.network-extensions` entitlement and a paid developer account.

  **Recommendation: build the tester first, not the tunnel.** The Android app is a *finder* — it
  tests configs and hands you links. That half needs no entitlement at all. Add a tunnel later, or
  never: users paste the winning links into whatever client they already trust.

  Also note: shipping a VPN-ish app on the App Store has real review risk in this category. A
  "config tester / link finder" with no tunnel is a much easier review than a VPN.

**3. Does it need to be on the App Store at all?** If it is for you, an unsigned build sideloaded
via Xcode (free account, 7-day refresh) or AltStore avoids every review and entitlement question.
Decide this first — it changes what you can build.

---

## Paste this

> I'm building an iOS version of an Android app called RayFinder. It finds working free proxy
> configs (vmess / vless / trojan / ss links published in public GitHub lists) by fetching them,
> parsing them into Xray outbounds, filtering out dangerous ones, and then actually **testing** them
> — a fast probe through a bundled proxy core, then a real traffic test (HTTP 204, a 100 KB speed
> download, and five site checks) before anything is shown to the user.
>
> A working Android version exists and is attached. It is ~4,000 lines of Java. **The seven "pure"
> files have zero Android imports and contain all the domain logic — that is the specification.**
> Port them faithfully; do not redesign the algorithm.
>
> **Read `CONTEXT.md` first.** It has every measured number behind every constant, and a list of
> real bugs that were already found and fixed — do not reintroduce them.
>
> **Read `CONTRACTS.md`** for the exact data shapes and the three interfaces the port must keep.
>
> Build it in this order, and do not skip ahead:
>
> 1. **Pure Swift port of `Json`, `Models`, `Parser`, `Safety`** + a Swift test target that ports the
>    existing assertions. This must pass before any networking exists. This is ~1,200 lines and it is
>    the part that is easy to get subtly wrong (VMess Base64 dialects, REALITY params, gRPC, the
>    "mislabelled ss://" case, distinct free-port allocation).
> 2. **`Sources`** — fetch, jsDelivr mirrors, bounded Base64 unwrap (max 3 levels, 4 MB input cap).
> 3. **The proxy core binding.** First get *one* config working end to end: start the core with one
>    HTTP inbound on 127.0.0.1, make one request through it, stop it. Nothing else matters until this
>    works. Tell me which core you picked and why before you build on it.
> 4. **`Scanner`** — the full pipeline, same stage order, same constants.
> 5. **`Geo`** — the country lookup for the flag. Bounded (8 threads, 6 s pass budget), cached per
>    address, IP literals passed straight through including IPv6, and a *failed* lookup is never
>    cached as "no country". Read `CONTEXT.md` section 5b for why the country cannot simply be read
>    out of the config's name.
> 6. **`Rename`** — the export name. This is the feature the user sees in their VPN client, so it is
>    not optional: the tags and flag are written into the link itself (URI fragment for
>    vless/trojan/ss, the `ps` field of the Base64 JSON for vmess). `CONTRACTS.md` section 9 has the
>    exact encoding rules, and getting percent-encoding or the vmess re-encode wrong **corrupts the
>    link**. The stored link is never modified; the rewrite is export-only.
> 7. **Persistence** (`UserDefaults` + Codable, but keep the JSON blob shape so state is portable) and
>    **the UI** (SwiftUI).
>
> Constraints, non-negotiable, copied from the Android project's rules:
>
> - **Never loosen a quality gate to raise the number of results.** Returning more configs by testing
>   less is not a fix.
> - **Only measured claims.** If you want to change a constant, measure it and show the table. Do not
>   tune by intuition.
> - **Every constant keeps its comment explaining the measurement behind it** (4 s probe timeout
>   because 1-2 s returned zero alive; 4 lanes because 1/2/4/8 measured 77/75/81/82 configs/min;
>   200 kbps default because single 100 KB windows are 4x-18x noisy; 20-minute scan clock).
> - **A zero-result run must be diagnosable from the log.** Port `VerifyStats` and keep the per-gate
>   counters.
> - **Batch the proxy core.** Starting and stopping it per config costs ~0.7 s of 1.32 s. Start one
>   instance with N inbounds and N routing rules, bind inbound i to outbound i, test on
>   `127.0.0.1:port_i`. That is a 2.18x win and it is the single biggest performance decision in the
>   codebase.
> - **Bound everything with a deadline**, and persist progress as you go — iOS will kill you for
>   background time exactly like Android will.
> - **Do not port the removed status feature.** Configs used to have a `status` field
>   ("untested"/"works"/"dead") behind ✓ Works / ✗ Dead buttons. Both the buttons and the field are
>   gone, along with the persisted `statuses` map and two rank buckets. The ranking is now
>   0 = never tested, 1 = seen, 2 = failed in the last 6 hours.
> - **Never modify a stored link.** The display name is written at export time only.
> - Tell me clearly when something in the attachments is a bug rather than a spec.
>
> Ask me which of the three decisions in `PROMPT.md` (core, tunnel-vs-tester, App Store) I have made
> before you start writing the core binding. Assume "tester only, no tunnel" if I do not answer.

---

## What to attach to the new chat

Everything in `HANDOFF_FILES.txt`. In short: the **ten pure files**, `test/CoreTest.java`,
`docs/HOW_IT_WORKS.md`, `docs/ios/PROMPT.md`, `docs/ios/CONTEXT.md`, `docs/ios/CONTRACTS.md`, and
`README.md`.

**Do not attach** `MainActivity.java` or `Store.java` as if they were a spec — they are the Android
UI layer and will pull the new chat into reproducing a Java UI in Swift. Attach them only if the new
chat asks how the UI wires the callbacks, and tell it explicitly that they are reference, not spec.

Also do not attach `libXray.aar` (53 MB, Android-only) — it is useless on iOS and wastes context.
