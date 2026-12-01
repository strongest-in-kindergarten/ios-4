# RayFinder iOS — fresh port

**Status: development checkpoint, not a finished app or an installable IPA.** The GitHub workflow builds a simulator test shell; scanning is not implemented or enabled.

## Decisions

- Official XTLS libXray v26.11.9 Apple CGO build, SHA-256 `7c58346709f1856782a48d8f9926fb815c8ad1bbaf9e5d9dec4ee0cd1f41ed6f`. The setup script downloads and verifies the official archive. The Android reference also uses libXray.
- Native Swift iOS finder/tester only, no device-wide tunnel.
- Default probe ceiling: **2,000**, confirmed by the user; the separate 20-minute deadline still applies.
- Personal-use distribution. GitHub can compile and test, but installation requires appropriate signing and a compatible installation method; unsigned builds alone are not installable.
- Work follows the new v2.24 handoff. No old status fields, user status buttons or old rank buckets will be added. Stored links stay untouched; the export rewriting and country lookup components are preliminary and not yet integrated.

## Verification so far

- The supplied Java reference and fixtures pass **153 assertions** (`bash Scripts/test-reference.sh`).
- The Swift package implements the beginnings of models, parser, canonical IDs, static safety, source extraction/downloading, core API, shortlist ordering, safe outbound pinning, probe/Stop scheduling, injectable verification gates, testable batched verification, Geo and export renaming. On Swift 6.1.2/Linux, **42 test cases passed including the optional Linux real-core test**. One test compares 2,787 supplied Iran fixture links with the supplied Java code for parse validity, host, port, protocol, ID and static safety. Regenerate with `Scripts/generate-oracle.sh`. These tests do **not** port all 153 Android assertions.
- The Linux real-core test uses the official v26.11.9 shared libXray (`libxray-linux-x64.zip` SHA-256 `c9ef50234579c8bd7120e50428494c15bc760a45b87c6d60538636ecf7aa12c3`). A request went through the Xray HTTP inbound to a controlled loopback server and returned HTTP 204. A separate Linux test completed HTTPS through Xray to a local TLS origin with a validated test certificate. Neither is **iOS proof**.
- The user supplied an iOS simulator log: the Apple bridge compiled, HTTP through actual Xray to a controlled origin passed, and HTTPS CONNECT to a mock proxy passed. In the first run, actual HTTPS through Xray reached the test TLS server but test-specific anchored trust evaluation failed. After changing to a fresh 90-day leaf signed by a test-only CA, the second run reset connections before TLS evaluation; the log does not show the new fixture setup output, suggesting the repository might still have the old workflow. Neither run passed the full HTTPS test. Setup now creates the fixture in the earlier setup step, checks the origin, and prints its log; those changes have not yet been tested on iOS, so the cause remains unconfirmed. Real-device validation remains necessary. The test CA private key is public fixture material under `TestSupport`, never production trust material.

## GitHub simulator checkpoint

Unzip the archive and upload the **contents of the RayFinderIOS directory**, including `.github`, to a new private repository. The workflow **RayFinder iOS checks** runs `swift test`, downloads and SHA-verifies the official Apple XCFramework, generates an Xcode project, and tests a simulator. Download and share the `ios-proxy-logs` artifact. `Scripts/setup-ios.sh` calls `Scripts/setup-test-tls.sh` to create a short-lived localhost test leaf under a public test-only CA; the workflow starts `TestSupport/https-origin.py`, checks its TLS identity and prints its log at the end of the job. The CA is trusted **only in the test**; production must use normal certificate validation. For local Xcode tests run the script and start the origin before running tests. This is a development checkpoint, not a signed or usable app. No Apple credentials are required for this test.

## Reference discrepancies requiring care

- `START_HERE-2.md` shows 1,550 probed yielding 4,500 alive, which is arithmetically impossible in the same funnel. `CONTEXT-2.md` shows a different 12,000-candidate funnel; neither should be used as an iOS measurement.
- The handoff says DNS-rejected endpoints are unsafe but also permits reverting to string-only checks when DNS rejects the entire shortlist. That fallback can connect to a private or blocklisted endpoint. A safe implementation must not silently reintroduce rejected addresses; make any deviation explicit and tested before networking.
- Parser.java claims a present but empty port is rejected, but actually defaults `host:` to 443. The Swift parser rejects a present empty port, preventing an unintended connection; an absent port still defaults to 443. This intentional safety fix is covered by tests.
- The Java parser normalizes a mislabeled `ss://` VLESS link by replacing the stored scheme. The new handoff explicitly forbids modifying stored links, so the Swift parser preserves the original source link while interpreting its outbound as VLESS. The preliminary exporter normalizes this scheme only on export and checks that the rewritten link reparses to the same outbound ID; the stored link remains unchanged.
- The safe pinning layer rejects XHTTP configurations with `extra` until all possible secondary destinations are vetted. It rejects mixed or failed DNS answers rather than reintroducing unchecked endpoints. This is a conservative behavior difference; transport interoperability must be device-tested.
- Swift's JSON number formatting may differ from Java for floating-point edge cases (e.g. unusual XHTTP extras); the 2,787-link fixture matches, but canonical IDs must be cross-tested against further Unicode and numeric inputs before claiming full parity.
- The handoff's personal-sideload wording calls the build unsigned. A real iPhone requires a suitably signed app, including for development and most sideload workflows.

Next: rerun the iOS simulator HTTPS proxy checkpoint with the revised test-only certificate setup; implement and validate real iOS resolver, TCP precheck, proxy traffic client, scanner orchestration and SwiftUI integration. The current Geo and verification stages use injectable service interfaces and mocks; they are not yet connected to an actual iOS scan. Their deadline guarantees depend on production implementations honoring deadlines and cancellation; a service that ignores them can overrun the budget. Verify malformed 204 handling with the actual Apple networking stack, since URLSession may suppress illegal response bodies. Finish reference regression coverage, verify signed real-device behavior and performance. No result should be called verified before these gates work end to end.
