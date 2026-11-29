# Plan — Honeypot Demonstration Overlay

## Local preview status

| Milestone | Observed state | Remaining work |
|---|---|---|
| 1. Session and views | Verified in the local preview. Both Chromium views show the same timer, counts, and recent events. | Actual OBS and second-PC verification remain release checks. |
| 2. Decoy services | Local protocol tests and packaged Windows smoke passed. The worker binds only selected loopback ports. Test clients exercise the passive HTTP login denial and SSH, RDP, and SMB negotiation. | Verify defensive limits and no-access behavior again under the installed isolated worker. |
| 3. Windows isolation | Panic Stop, partial startup, worker crash, and orphan cleanup passed on the build PC. The worker inherits the operator identity in this preview. | Implement and verify Windows identity, filesystem access, and egress policy under the installer. Use an elevated test environment. |
| 4. Account-free tunnel | Start fails closed when tunnel or sandbox-required mode is requested. The Muse tunnel provider prototypes remain in the source tree. | Select and verify the relay after isolation passes. Prove reachability and outage behavior on an approved test machine. |
| 5. Windows packaging | Self-contained preview ZIP verified on Windows 11 Pro build 26200 with SDK 10.0.404. | Build and certify the MSI provision, upgrade, rollback, and uninstall on a clean second Windows PC. |

The Muse handoff had source and prototype artifacts, with no Git metadata. The preview extends its session, protocol, worker, and display code. `SessionLog` keeps per-take file handling and exports out of the session state machine. `LiveView` gives both pages the same renderer. The packaging and smoke scripts provide repeatable checks for a fresh extracted copy. The feature delivery skill installation contains only its entry point. Inventory and readiness were reviewed manually against the brief, with automated skill validators deferred.

The confirmed [project brief](PROJECT_BRIEF.md) defines scope and release gates.

## Implementation assumptions

- Windows 10/11 64-bit operator PCs; one operator, present for each session.
- Outbound internet is available for the tunnel milestone; the app must still run and label itself “local only” without it.
- No router administration, no accounts, no paid services, no virtual machine, and no operator-owned server will be introduced.
- Attacker-supplied bytes, usernames, and passwords are untrusted data in every code path, including display.
- Quiet live periods are accepted. The app reports tunnel state honestly instead of manufacturing activity.

## Resolved technical decisions

| Decision | Choice | Source / evidence | Rejected alternative |
|---|---|---|---|
| Language and runtime | C# on .NET, SDK pinned to 10.0.404 in `global.json` | `dotnet --list-sdks` on the build PC shows 8.0.428, 9.0.310, 9.0.321, 10.0.404; ASP.NET Core 10.0.15 runtime present | System-default SDK (unpinned, drifts across PCs) |
| App target | `net10.0`, self-contained Windows publish for target PCs | .NET 10 is the current LTS line on this machine; self-contained output needs no runtime install on filming PCs | `net8.0` (support ended November 2026) |
| Test stack | xUnit 2.9.3, Microsoft.NET.Test.Sdk 17.14.1, xUnit runner 3.1.4, coverlet.collector 6.0.4 | Template restore on 2026-11-28 succeeded with these pins; each version is present in the local NuGet cache (`~/.nuget/packages`) | “Latest” unpinned test packages |
| UI transport | ASP.NET Core minimal app serving dashboard, overlay, JSON state, and server-sent events on localhost only | ASP.NET Core shared framework already installed; one session state feeds both views | Separate desktop UI plus separate overlay server (two state copies) |
| Process split | Trusted `Honeypot.App` (session, counter, log, views) plus untrusted `Honeypot.Worker` (listeners only), events over a schema-validated local channel | Brief trust boundary: attacker bytes must never share a process with display and log writing | Single-process listeners (one parser flaw reaches everything) |
| Counting | Log first, then count. Connection = accepted arrival. Attempt = interaction beyond arrival per protocol rules below | Brief counting decision (both tallies shown) | Counting arrivals inside the accept loop before logging (counter can outrun evidence) |
| Tunnel | Provider interface in code; first provider is an account-free public TCP tunnel; provider verified live before the exposure milestone | Operator confirmed zero accounts only, accepting random ports and quiet takes | Bundling one hard-coded vendor client with no fallback or degraded state |
| Packaging | Installer EXE with one-time admin step for firewall rules and the low-privilege worker identity; SHA-256 recorded per build | Brief install decision (installer EXE, admin once) | Portable no-admin EXE (cannot set firewall or worker identity) |

### Counting rules (normative for code and tests)

- **SSH:** connection on accept, attempt on a client version line. The worker closes before key exchange or authentication.
- **FTP:** connection on accept, attempt per recognized command. Log USER and PASS as fixed verb labels, and other command verbs as FTP-COMMAND. The worker discards arguments.
- **HTTP:** connection on accept and attempt on a recognized request line. POST to `/login` counts as an observed login request and returns an empty 403. Other recognized requests return an empty 404. Malformed input returns an empty 400.
- **RDP:** connection on accept, attempt on an X.224 connection request. Reply with a fixed negotiation failure.
- **SMB:** connection on accept, attempt on a recognized SMB1 or SMB2 negotiate command. Close the connection as the rejection.
- All responders bind to loopback. Each handled client has a five-second lifetime. The worker allows 32 simultaneous interactions and admits up to 48 connections per peer per five-second window for protocol handling. Accepted sockets still create connection events. FTP reads up to four command lines of 1,024 bytes each. HTTP and SSH read up to 1,024 bytes. RDP and SMB read at most 18 bytes.

## Open non-product questions

| Question | Owner | Due | Impact |
|---|---|---|---|
| Which account-free tunnel provider carries five TCP services within its terms? Verify port behavior, terms, and reliability against the live service. | Build agent | Before Milestone 4 | Blocks live-internet milestone only |
| Which exact firewall-rule and worker-identity commands succeed on a clean Windows 11 PC without leftover state after uninstall? | Build agent with Randy on second PC | Milestone 3 certification | Blocks sandbox certification |
| Installer builder choice (Inno Setup vs WiX) based on what is available on the build PC at packaging time. | Build agent | Milestone 5 | Blocks installer milestone only |

## Architecture notes

- `src/Honeypot.Core` — Idle, Running, and Paused session states, monotonic elapsed time, log-first counters, bounded feed, versioned event schema, and shared HTML encoder.
- `src/Honeypot.Listeners` — five loopback responders with fixed labels, byte caps, timeouts, and rate limits.
- `src/Honeypot.Worker` — listener process. The preview reports events over redirected stdout with a versioned schema. It exits when the parent's stdin pipe closes. Dedicated Windows isolation is an open installer requirement.
- `src/Honeypot.App` — trusted host: owns session state, appends each event to the local log before incrementing counters, serves `/` (dashboard), `/overlay` (transparent OBS source), `/api/state`, and `/api/events` (server-sent events) on localhost only, and owns Start, Pause, Resume, Reset, Stop, and Panic Stop.
- `src/Honeypot.Tunnel` — Muse's provider interface and prototypes. Preview configuration checks reject tunnel Start and display the reason before any listener binds.
- `tests/Honeypot.Tests` — unit tests for Core, protocol negative tests for Listeners (local sockets, test clients), and reconciliation tests (log lines equal counters).
- Data flow: peer bytes → listener (fixed response, capped) → validated event → App log append → counter increment → dashboard and overlay update. No path skips the log.
- Findings acceptance: a running session without listener traffic keeps counts and feed empty. The event stream rejects writes. Requests from test clients exercise the same listener-to-log path during verification. Neither display offers a traffic generator.
- Display safety: fixed interaction labels, validated loopback peer addresses, and DOM `textContent` in both views. Peer addresses are hidden by default. Login values never enter JSON or the DOM.

## Research and version-verification notes

- 2026-11-28: `dotnet --list-sdks` and `dotnet --list-runtimes` confirm SDK 10.0.404 and ASP.NET Core 10.0.15 on the build PC. Scaffold restore succeeded with xUnit 2.9.3, Microsoft.NET.Test.Sdk 17.14.1, xUnit runner 3.1.4, and coverlet.collector 6.0.4; each version is present in the local NuGet cache. The solution uses the `.slnx` format produced by the .NET 10 templates.
- Tunnel providers, well-known-port behavior, and any bundled third-party binary license must be verified against the provider’s current published terms during Milestone 4. No provider behavior is asserted here.
- Skill templates referenced by the project-setup skill (`templates/`, `docs/CODE-QUALITY.md`, `docs/RED-DRILLS.md`) are not present in this machine’s skill install, so gate configuration is authored directly for C# in this plan and in `Directory.Build.props` / `.editorconfig`. That gap is recorded rather than reported as template coverage.

## Milestones

### Milestone 1 — Session core, counters, and both views (local, no listeners)

- Goal: Pressing Start, Pause, Resume, Reset, and Stop drives one timer and one counter set, visible identically on dashboard and overlay, with log-first counting proven by tests.
- Scope: Core state machine, counters, event schema, encoder, App hosting with dashboard and overlay, event injection through an internal test seam (test clients only, not a product simulator).
- Files affected: `HoneypotOverlay.sln`, `global.json`, `Directory.Build.props`, `.editorconfig`, `src/Honeypot.Core/**`, `src/Honeypot.App/**`, `tests/Honeypot.Tests/**` (core tests).
- Implementation steps: Create solution and projects; implement the state machine with an injectable clock; implement log-first counter; serve both views from one state snapshot; stream updates with server-sent events.
- Acceptance criteria: Timer accrues only while Running; Pause freezes timer and counters; Reset requires confirmation in the UI and zeroes both; both views show identical totals from the same snapshot; every injected test event appears in the log before the counter reflects it.
- Required tests and red drills: State-transition tests (including illegal transitions), counting-rule unit tests, encoder tests. Red drill: break the log-before-count order and prove the reconciliation test fails, then restore.
- Required gates: `dotnet format --verify-no-changes`, Release build with warnings as errors, full test run, dependency audit.
- Required doc updates: README run instructions for local mode; CHANGELOG initial entry.
- Required security checks: Localhost-only binding test; encoder drill with a script-bearing test string proving it renders inert.
- Required performance checks: State snapshot update under one second after an event (manual observation recorded).
- Certification checklist: All gates green; red-drill evidence recorded below; README commands each run successfully.

### Milestone 2 — Five low-interaction fake services (local listeners)

- Goal: SSH, RDP, SMB, HTTP login, and FTP listeners that attract interaction, never grant access, and feed the counter under the normative rules.
- Scope: Listeners library, Worker host, named-pipe event channel, local test clients. Listeners bind to localhost in this milestone; tunnel exposure is Milestone 4.
- Files affected: `src/Honeypot.Listeners/**`, `src/Honeypot.Worker/**`, `src/Honeypot.Tunnel/**` (interface only), `src/Honeypot.App/**` (worker supervision), `tests/Honeypot.Tests/**` (protocol tests).
- Implementation steps: Implement one listener interface; add each protocol responder with fixed replies, byte caps, timeouts, and per-peer rate limits; validate every event against the Core schema before it can move a counter.
- Acceptance criteria: A scripted client can trigger each counting rule; no client ever receives a shell, desktop, share, file, or successful auth; oversize and idle connections are closed; Worker crash leaves counters intact and listeners off until explicit Start.
- Required tests and red drills: Positive trigger test per protocol rule; negative test per protocol (auth never succeeds); cap and timeout tests. Red drill: make FTP accept a login in a throwaway copy and prove the negative test fails, then discard the copy.
- Required gates: Same as Milestone 1, plus a full local drill script run.
- Required doc updates: README listener and safety sections; CHANGELOG entry.
- Required security checks: Confirm no listener binds a non-localhost interface in this milestone; review every fixed response for information leakage (no real hostnames, users, or paths).
- Required performance checks: 100 rapid local connections without counter drift (reconciliation test asserts log equality).
- Certification checklist: Protocol matrix green; negative tests green; drill evidence recorded.

### Milestone 3 — Sandbox, firewall, and panic stop on Windows

- Goal: The Worker runs least-privilege with no LAN pivot and no outbound path except the tunnel, and Panic Stop provably leaves nothing listening.
- Scope: Install-time identity and firewall scripts, Worker launch under that identity, App health panel checks (worker identity correct, rules present, listeners off at idle).
- Files affected: `installer/**`, `src/Honeypot.App/**` (health panel), `src/Honeypot.Worker/**` (identity checks), README operations sections.
- Implementation steps: Author idempotent install and uninstall scripts; add startup self-checks that refuse Start with a plain-language reason when identity or rules are wrong; implement Panic Stop as tunnel close, Worker termination, and socket verification.
- Acceptance criteria: Worker cannot read the operator’s documents folder (verified denial test); Worker outbound to a LAN test address is blocked while the tunnel path remains available; after Panic Stop, a socket scan shows no honeypot listeners.
- Required tests and red drills: Denial tests run under the worker identity where the environment permits; otherwise a documented manual check on the second PC. Red drill: remove one firewall rule in a test setting and prove the health panel refuses Start.
- Required gates: Same code gates; script analyzer pass for any PowerShell.
- Required doc updates: README install, health, panic, and uninstall sections; PLAN evidence.
- Required security checks: Least-privilege review; uninstall leaves no identity, rules, or listeners behind (verified).
- Required performance checks: N/A beyond Start latency observation.
- Certification checklist: Second-PC checks recorded or explicitly deferred with owner and date; no silent skips.

### Milestone 4 — Account-free tunnel exposure

- Goal: From any network, with no account and no router changes, Start exposes the five listeners through the managed tunnel and reports its state honestly.
- Scope: Tunnel provider implementation behind the interface, provider state in both views, degraded local-only mode.
- Files affected: `src/Honeypot.Tunnel/**`, `src/Honeypot.App/**`, `src/Honeypot.Worker/**`, README exposure section.
- Implementation steps: Verify candidate providers against current terms; implement the selected provider; map each listener through it; surface assigned endpoints and provider failures verbatim.
- Acceptance criteria: On a NAT network with no port forwarding, an external test client reaches at least the provider-supported services and moves the counters; provider outage during a session flips the UI to degraded without losing logged counts; Stop closes the tunnel first.
- Required tests and red drills: Provider-contract tests with a fake provider; outage drill (kill provider mid-session, prove degraded state and intact log). Red drill: force a provider “success” lie in a test double and prove the UI still requires a real external probe before claiming Online.
- Required gates: Same code gates; dependency and license audit for anything bundled.
- Required doc updates: README exposure and troubleshooting; CHANGELOG; brief decision ledger updated with the verified provider.
- Required security checks: Confirm listeners still have no direct non-tunnel binding; confirm tunnel failure never falls back to direct exposure.
- Required performance checks: Event-to-display latency observed under tunnel load.
- Certification checklist: External-probe evidence recorded; fallback-to-direct-exposure proven absent.

### Milestone 5 — Installer, portability proof, and release hygiene

- Goal: One verified installer that a second Windows PC can install once (admin approval) and run, with checksum and rollback documented.
- Scope: Installer build, self-contained publish, `artifacts/` versioning, second-PC acceptance, final docs.
- Files affected: `installer/**`, `artifacts/**`, `README.md`, `CHANGELOG.md`, agent instruction files.
- Implementation steps: Build the installer; publish self-contained; compute SHA-256; run install, idle, session, panic, and uninstall checks on the second PC; record results.
- Acceptance criteria: Second PC reaches idle dashboard with no runtime install; checksum matches the CHANGELOG value; prior-version rollback works by reinstall; uninstall is clean.
- Required tests and red drills: Full gate run on the release build; installer red drill (corrupt one firewall step in a test installer and prove the health panel catches it on launch).
- Required gates: Full `quality` command; secret scan; dependency audit.
- Required doc updates: README finalized from executed commands only; CHANGELOG release entry; brief and plan status updated.
- Required security checks: Secret scan of the repository; installer contents inventory (no logs, no test payloads, no credentials).
- Required performance checks: Installer size and idle memory recorded against brief budgets.
- Certification checklist: Second-PC evidence recorded; checksum recorded; deferred items (signing, legal review) still listed as blocking only public release.

## Security gates (every milestone)

- Build with warnings as errors and analyzers at the configured level; no blanket suppressions. Any suppression names one rule and one reason in code and is mirrored in this plan.
- `dotnet list package --vulnerable` (security audit) must report no vulnerable packages for the release build, or each finding is recorded with owner and disposition.
- Secret scan of the working tree before any installer is copied to another PC. This machine’s skill install provides no scanner binary, so the scan tool and its canary drill are selected at Milestone 1 scaffolding and recorded here once run.
- No real credentials, hostnames, or client data in code, tests, logs produced by tests, or docs. Test payloads use reserved example values.
- Output encoding drill: an event field containing markup must display as inert text on dashboard and overlay.

## Performance gates

- Counter and timer display update within one second of a logged event (observed and recorded per milestone).
- Idle memory target under 150 MB for App plus Worker on the build PC (recorded at Milestone 5).
- Log growth produces an operator-visible warning at the configured cap instead of silent disk fill.

## Documentation requirements

- `README.md` contains only commands that were executed successfully in this environment, with the Windows version and SDK they ran under.
- `CHANGELOG.md` records shipped behavior and installer checksums, never planned behavior as if shipped.
- Agent instruction files (`AGENTS.md` as canonical, adapters pointing to it) carry the scan → reuse → create rule, gate commands, red-drill duty, and brief-update duty. Created at scaffolding; content rules live there, not duplicated in this plan.

## Definition of done (first release)

- Milestones 1–5 certified in order, with red-drill evidence and gate output recorded.
- Dashboard and overlay run from one installer on two Windows PCs with no accounts, no router changes, and no virtual machine.
- No fake service grants access under any test, Panic Stop leaves nothing listening, and counter totals always equal log evidence.
- Deferred items, including code signing and qualified legal review of live detail, remain open until their owners complete them.

## Red-drill and gate evidence log

| Date | Drill or gate | Expected failure or pass | Observed | Status |
|---|---|---|---|---|
| 2026-11-28 | Release build, warnings as errors (`latest-all` analyzers) | Pass with zero warnings | Build succeeded, 0 warnings, 0 errors | Passed |
| 2026-11-28 | Format gate (`dotnet format --verify-no-changes`) | Pass | No changes required | Passed |
| 2026-11-28 | Full test run | 11 passed | Passed 11, failed 0, skipped 0 | Passed |
| 2026-11-28 | Package audit (`dotnet list package --vulnerable --include-transitive`) | No vulnerable packages | None reported for App, Core, or Tests | Passed |
| 2026-11-28 | Red drill: count before logging in `Session.RecordEvent` | Counting tests fail | 2 failed (`EventIsLoggedBeforeItsCounterMoves`, `LogFailureLeavesEveryCounterUnchanged`), exit code 1 | Caught as designed |
| 2026-11-28 | Restoration after drill (log-first order) | Green again | Format clean; 11 passed, 0 failed | Passed |
| 2026-11-28 | App smoke drill (Start, 2 s accrual, Pause, both views) | Timer runs; dashboard and overlay return 200 | State moved Idle → Running → Paused; elapsed reached 2 s; dashboard contains Panic Stop; overlay is transparent; port 5080 free after shutdown | Passed |
| 2026-11-28 | Original Muse checkpoint | Core and views usable locally | 11 tests passed at the milestone 1 checkpoint. Later files arrived ahead of the documentation. | Historical |
| 2026-11-28 | 0.1.1 quality and scripts | Format, clean Release build, full tests, NuGet and PowerShell checks | 18 tests passed. Zero Release warnings or errors, zero vulnerable packages reported for six projects, and zero PSScriptAnalyzer 1.25.0 findings in the quality, package, and smoke scripts. | Passed |
| 2026-11-28 | Extracted 0.1.1 preview on Windows 11 | Loopback, control origin checks, both exports match counters, usable lifecycle | Verified all five sockets, selected-service start, rejected login, pause and resume, Reset, Panic Stop, cleanup on port collision, worker crash, and parent death. App plus worker used 90.9–93.2 MiB working set in successful smoke runs. | Passed |
| 2026-11-28 | Log cap and unsafe config | Show failures and close or refuse listeners | Filled a disposable take to the cap. The next event left the feed and counters unchanged, paused the timer, and closed the socket. Tunnel, required sandbox, and malformed config all returned 409 before binding. | Passed |
| 2026-11-28 | Chromium UI | Keyboard Start, focus indicator, synchronized dashboard and overlay, responsive layout | Checked 360, 1280, and 1920 px widths, 720p and 1080p overlay, transparent outside the card, peer warning and toggle, and Panic Stop. One HTTP reply reached the rendered overlay count in 335 ms. | Passed on Chromium |
| 2026-11-28 | Red drill, HTTP denial | Simulated successful HTTP login fails the protocol test | Changing the 403 response to 200 failed the expected test. Restored exact source bytes. | Caught as designed |
| 2026-11-28 | Red drill, elapsed time | Injected one-second error fails the timer test | Expected 3 s, observed 4 s. Restored exact source bytes, then 18 tests passed in the disposable copy. | Caught as designed |
| 2026-11-28 | Red drill, Reset | Reset without stopping the worker fails the packaged smoke test | Disposable build failed with “Reset did not stop and clear the session.” Restored exact source bytes and reran the verified preview smoke successfully. | Caught as designed |
| 2026-11-28 | Secret scanner and package inventory | Clean source and no unneeded executable, logs, or tests in the ZIP | Gitleaks 8.30.1 reported zero leaks in staged source, caught one synthetic canary, then returned to zero. ZIP inventory contains app, worker, and runtime, with no tunnel binary, installer, or session logs. | Passed for preview |
| 2026-11-28 | GitHub-hosted Windows CI | Build from public source and test a fresh extracted package on both runner images | Windows Server 2022 and 2025 each passed the quality gate with 18 tests and all loopback smoke checks. [Run 46206404716](https://github.com/RandyNorthrup/honeypot-demonstration-overlay/actions/runs/46206404716) tested commit `0f7e966`. | Passed |
| 2026-11-28 | 0.1.2 findings provenance | Quiet session remains empty. The event feed refuses writes. Passive HTTP responses cannot generate traffic. | 19 tests and extracted-package smoke passed locally and on Windows Server 2022 and 2025 in [run 46207162595](https://github.com/RandyNorthrup/honeypot-demonstration-overlay/actions/runs/46207162595). Both Chromium views stayed at zero until a test request and updated afterward. Adding an HTML button to a disposable HTTP response failed the passive-response test. Restoring the exact bytes returned it to green. | Passed |

## Deferred gates

| Gate | Reason | Owner | Next action |
|---|---|---|---|
| Template-based lint/security configs from the skill package | Skill templates and quality docs are absent from this machine’s skill install | Build agent | Author C# configs directly at scaffolding; record analyzer choices in this plan |
| Code signing | No signing identity in first release | Randy | Assign identity before any public release |
