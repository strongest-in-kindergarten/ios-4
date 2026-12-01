# RayFinder iOS — development checkpoint

**Not finished and not an installable IPA.** The manual finder, persistence and SwiftUI are connected, and a public-source end-to-end scan ran on the iOS simulator. A signed physical-device build has not been tested. The optional HTTPS stability gate is experimental and may reject all results; see below. Do not treat this checkpoint as a production-ready release.

## What it does

A finder/tester, not a device-wide VPN. It loads public or custom sources, parses and deduplicates links, filters and DNS-pins safe endpoints, does TCP prechecks, probes in four Xray lanes (up to five per batch), and verifies batches through loopback Xray proxies with strict HTTP 204, speed and site gates. It persists progress, settings and results; enriches with bounded Geo lookups; and exports renamed links without changing stored originals. Default probe ceiling is 2,000, with a separate 20-minute deadline. Stop probing and full cancellation are separate controls.

It uses official XTLS libXray **v26.11.9** Apple CGO: SHA-256 `7c58346709f1856782a48d8f9926fb815c8ad1bbaf9e5d9dec4ee0cd1f41ed6f`. `Scripts/setup-ios.sh` downloads and verifies it. Personal sideloading requires a correctly signed build; an unsigned simulator build is not installable on a phone.

## Verified results and limitations

- Java reference: 153 assertions passed. Swift 6.1.2/Linux: 67 tests, one opt-in test skipped, zero failures with the official Linux core. Swift tests include a 2,787-link Java differential, not a complete port of all Java tests.
- [Simulator run 46661826132](https://github.com/strongest-in-kindergarten/ios-4/actions/runs/46661826132) passed 14 iOS tests, including an actual full scan from a public source using the Apple core. In this one run, 50 candidates were probed, 44 responded, 20 were verified, 14 passed all enabled gates and 10 were returned (the configured result limit). Xray logged the HTTPS speed and site CONNECTs through assigned proxy inbounds. These counts are time- and network-dependent; stability was **off**. This does not establish reliability on a physical iPhone.
- [Simulator run 46664614306](https://github.com/strongest-in-kindergarten/ios-4/actions/runs/46664614306) passed 14 tests and skipped the opt-in live test. A controlled raw-TLS fixture checked system-root rejection of a test CA, hostname mismatch, clean 204, illegal framing and delayed body rejection. Its explicit test CA is internal to tests and is never installed by production.
- [Simulator run 46666922661](https://github.com/strongest-in-kindergarten/ios-4/actions/runs/46666922661) **failed**. The public `www.gstatic.com` HTTPS stability request was routed through Xray and passed TLS/headers, but failed at the required clean TLS EOF. Also, the older controlled URLSession TLS test intermittently received a transport error instead of the expected certificate error. The optional raw HTTPS recheck now uses hostname-aware system trust and fails closed on an unclean TLS close; this protects against truncated responses, but the compatibility issue means it may reject every candidate. Do not assume it is working on real proxies. The public-endpoint experiment is opt-in in subsequent test runs (`RAYFINDER_LIVE_HTTPS204_TEST=1`).
- Raw HTTP 204 is inspected through CONNECT because ordinary Xray HTTP proxying can strip malformed framing/body. It requires EOF, and may reject valid keep-alive responses. An intermittent simulator CONNECT delay remains undiagnosed. No gates have been weakened to inflate counts.
- A Linux public scan once appeared to return results, but Xray logs showed FoundationNetworking bypassed the HTTPS proxy. Those successes were invalid; non-raw Linux production requests now fail closed. The Linux scan is not a performance measure for iOS. A Linux URLSession teardown crash was also observed; no workaround is enabled.
- Native core calls and `getaddrinfo` cannot be forcibly interrupted. Worker limits and lifecycle gates bound/contain late work, but a stalled native operation can still occupy a worker. XHTTP `extra` is rejected until secondary destinations can be vetted. Further protocol, cancellation, ID-compatibility and physical-device testing are needed.

## Build and test

On a Mac with Xcode, Python 3 and XcodeGen:

```sh
bash Scripts/setup-ios.sh
open RayFinderIOS.xcodeproj
```

Choose your development team and a unique bundle identifier, then build and sign for your own device. GitHub Actions can compile/test an unsigned simulator build; it does not provide a signed IPA. For local simulator tests, `Scripts/setup-ios.sh` creates a test TLS leaf, and `python3 TestSupport/https-origin.py` must run in the project directory. The test CA is only a fixture and is never a production trust anchor.

Run Swift tests with `swift test` and the Java handoff checks with `bash Scripts/test-reference.sh`. The live scanner test is opt-in via `RAYFINDER_LIVE_IOS_TEST=1` in the test process; it depends on external sources and should not be treated as a deterministic unit test. The latest known local Linux workflow includes fixture readiness and cleanup improvements that may differ from the deployed GitHub workflow.

## Intentional reference differences

DNS-rejected endpoints are not reintroduced as a fallback. A present empty port is rejected rather than silently defaulted. Mislabelled `ss://` VLESS links remain untouched in storage and are normalized only at export after an ID round-trip check. Swift numeric JSON formatting and rare transport cases need further comparison with the Java implementation.
