# CONTRACTS — data shapes and interfaces the iOS port must keep

These are the seams between the domain logic and the platform. Keeping them makes the port
testable and keeps saved state portable.

---

## 1. The core binding interface

The entire proxy core is reached through **one function**:

```swift
protocol CoreInvoker {
    func invoke(_ requestJson: String) throws -> String
}
```

Request envelope (always this shape):

```json
{ "apiVersion": 3, "method": "<method>", "payload": { ... } }
```

Response envelope:

```json
{ "success": true, "data": { ... }, "error": "" }
```

The four methods used:

| method | payload | returns |
|---|---|---|
| `convertShareLinksToXrayJson` | `{ "text": "link\nlink\n..." }` | `data.outbounds[]` |
| `pingBatch` | `{ "configs": [{ "xrayJson": "<json string>" }], "timeout": 4, "url": "<ping url>", "warm": false }` | `data.results[]` of `{ success, delay }` — **max 5 configs** |
| `runXray` | `{ "xrayJson": "<full config json string>" }` | — |
| `stopXray` | — | — |

Note the double encoding: `configs[i].xrayJson` and `payload.xrayJson` are **strings containing
JSON**, not nested objects. A single outbound is wrapped as `{ "outbounds": [ <outbound> ] }`.

Port note: on iOS this protocol is implemented over whichever core you choose; every other file is
unchanged. Do not let the core's API shape leak into the pipeline.

---

## 2. The proxy test client

Verification does not use the core's API — it makes ordinary HTTP requests through a local HTTP proxy:

```swift
// proxy = 127.0.0.1:<port for this config's inbound>
var request = URLRequest(url: url)
request.timeoutInterval = timeout
// route via HTTP proxy on 127.0.0.1:port, User-Agent: a normal mobile browser string
```

On Apple platforms `URLSession` does not take a per-request proxy; use a `URLSessionConfiguration`
with `connectionProxyDictionary` per port, or drop to `Network.framework` / raw sockets. **This is the
main platform-specific piece of work in the verification stage — budget for it explicitly.**

Two behaviours that must survive:

- **204 checks require an empty body.** A 204 response with content is an interceptor, not a tunnel.
- **The speed clock starts after the response headers arrive**, not when the request starts. Including
  DNS + TCP + TLS in the timing reported a 4,500 kbps config as 880 kbps.

---

## 3. Progress and control (UI ← → scanner)

```swift
protocol ScanProgress {
    func status(_ message: String, done: Int, total: Int)
    func log(_ message: String)
    func summary(_ text: String)
    func probed(_ ids: [String])
    func failed(_ ids: [String])
}

protocol ScanControl {
    func cancelled() -> Bool
    func stopProbing() -> Bool
}
```

`probed` and `failed` are the persistence hooks: probed ids stop configs being treated as "new"
next run; failed ids feed the 6-hour cooldown ranking. Both must be called even on a cancelled scan.

---

## 4. Persisted state

One JSON blob in one key. Keep the shape so state can be moved between platforms.

```json
{
  "settings": { ... },
  "results": [ <Cfg> ],
  "lastScan": "...", "lastError": "...", "lastReport": "...",
  "lastNewLinks": ["..."],
  "probedIds": ["..."],
  "failedIds": { "<id>": 1732800000000 }
}
```

The blocklist text lives under **its own key**, never inside this blob: it is ~71 KB and re-serialising
it on every settings save was measurable on the UI thread.

`load()` must swallow all errors. A corrupt state file must never stop the app from starting.

---

## 5. `Settings` — fields and defaults

```
sources: [String]            = the 15 shipped URLs
extraLinks: String           = ""
blockPrivate: Bool           = true
useBlocklist: Bool           = true
allowUnencrypted: Bool       = false
allowInsecure: Bool          = false
maxResults: Int              = 30      (clamped 10...500)
testCount: Int               = 2000    (clamped 50...20000)  — a ceiling, the clock stops the scan
minSpeedKbps: Int            = 200     (clamped 50...5000)
minSitesOk: Int              = 1       (clamped 1...sites.count)
requireStability: Bool       = false
sites: [Site]                = the 5 built-ins
cachedBlocklistAt: Int64     = 0
```

Not persisted here (owned by the store): `knownStatuses`, `seenIds`, `failedIds`, `cachedBlocklist`.

**The absent-vs-explicit rule.** When decoding:

```swift
let speed = blob["minSpeedKbps"] ?? 200      // absent (old install) -> CURRENT default
```

and never override a value that is present. There is exactly one migration that changes an *explicit*
old value (the v2.0 pair `500 kbps + 2 sites` → `300 + 1`), and it is keyed on both values together.

---

## 6. `Cfg` — one parsed config

```
link, source, protocol, host, port, outbound (nested JSON), traits: [String],
id (FNV-1a hash of the canonical outbound), pingMs: Int, speedKbps: Double,
sitesOk: [String], country ("US", or "" when unknown), addedAt: Int64
```

`passed: Bool` and `updated: Bool` are **transient** — per-run, never persisted.

**v2.22 change — do not port the old `status` field.** Up to v2.21 a config carried
`status: "untested" | "works" | "dead"`, backing ✓ Works / ✗ Dead buttons on each card. Those
buttons are gone, and with them the field, the persisted `statuses` map, and two of the five rank
buckets. Configs are no longer user-markable: everything in the list has already passed the traffic
test. `country` replaces `status` in the persisted shape; a state blob written by an older version
simply loads with no country.

`id` must be the FNV-1a 32-bit hash of the canonicalised outbound (sorted keys, formatted JSON), in
8 lowercase hex chars. Do not substitute Swift's `Hashable` — it is randomly seeded per process, so
ids would change between launches and break the cooldown ledger.

---

## 7. `Site` — one reachability check

```
key: String       // stable id, e.g. "youtube"
url: String       // must be http(s)
match: String     // a word that must appear in the first 16 KB of the body
label: String     // short UI label, e.g. "YT"
```

Parsing rejects a site whose url is not http(s) or whose `match` is empty. Text format for the
settings editor is `Label | https://url | matchword`, one per line.

Default five: YouTube, Instagram, Twitch, AI Studio (Google), GitHub.

---

## 8. URL constants

```
BLOCKLIST_URL   = the CIDR threat-intel list (cached 24 h)
PING_URL        = http://cp.cloudflare.com/generate_204
PING_URL_ALT    = http://www.gstatic.com/generate_204
PING_URL_HTTPS  = https://www.gstatic.com/generate_204
SPEED_URL       = https://speed.cloudflare.com/__down?bytes=100000
MIN_SITES_OK    = 1
```

Take the exact `BLOCKLIST_URL` value from `Models.java` — do not guess it.

---

## 9. Exporting links — the config NAME (v2.24, do not skip this)

This is the feature that is easiest to miss in a port, and it is the one the user actually sees.
When the app copies or shares configs, each link is **rewritten to carry a display name** — the site
tags plus the country flag. That name is what v2rayNG / NekoBox / Shadowrocket show in their server
list after import. It is *not* a label in this app's UI.

The stored `Cfg.link` is **never** modified. The rewrite happens in the exporter only, so
de-duplication and the tested config keep working against the original link.

### Where the name lives, per scheme

| scheme | carrier | rules |
|---|---|---|
| `vless://` `trojan://` `ss://` | URI fragment after `#` | replace everything after the first `#`; if there is no `#`, append one |
| `vmess://` | `ps` key inside the Base64 JSON body | decode, replace `ps`, re-encode, keep every other key and its order |

### The name format

```
YT · TWITCH DE 🇩🇪
```

- Site labels come from the configured `Site.label`, upper-cased, joined with ` · `.
- At most **3 tags**, then `+N` for the rest — a client shows a remark on one narrow row.
- The country is the two-letter code **plus** its flag emoji, always last, never omitted for length.
- Whole name capped at 42 characters.
- If the config has no sites and no country, the link is returned **byte-identical**.

### Encoding rules that break links if you get them wrong

- **Percent-encode the fragment.** Space is `%20`, **not** `+` (a `+` in a fragment is a literal
  plus to some clients). A raw space, `#`, `&` or `?` in the fragment truncates the link.
- **Percent-encode only the unreserved set**: `A-Z a-z 0-9 - _ . ~` pass through, everything else
  becomes `%XX` of its **UTF-8 bytes** (multi-byte emoji become 4 `%XX` groups each).
- **vmess must be re-encoded, not rebuilt.** Swift's `JSONEncoder` will happily reorder keys or
  escape `/` differently; the tested behaviour decodes to a dictionary, replaces `ps`, and re-encodes
  preserving every other field. Round-trip a sample through your own parser before trusting it.
- **Base64 standard alphabet with padding**, not URL-safe. The vmess body is standard Base64.
  (`URLSession`/`Foundation` has `Data(base64Encoded:)` and `base64EncodedString()` — use those, but
  verify the padding, because some clients emit unpadded bodies.)

### The safety rule

Wrap the whole rewrite: if it throws, or if the rewritten link **fails to re-parse with your own
parser**, return the original link. A name is a nicety; a corrupted link is a total loss.

### How this was verified on Android (repeat this on iOS)

- 60 random configs sampled from the live source lists (34 vless, 15 vmess, 11 ss).
- Rewritten, then re-parsed: **37/37** came back to the same host, port and protocol, with an
  identical `endpointKey`.
- An **independent parser** (a different language, different Base64/JSON implementation) agreed on
  **55/55**, confirming the vmess JSON kept all 12-15 original fields.
- Unit tests cover: the old remark is replaced not appended, the name is percent-encoded, a config
  with nothing to say exports unchanged, and the Base64 encoder round-trips with the decoder.

Port `Rename.java` as one file with the same tests. It has no dependencies except the JSON parser
and `Geo` (for the flag emoji and country-code validation).
