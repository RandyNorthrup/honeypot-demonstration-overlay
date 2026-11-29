# Project brief — Honeypot Demonstration Overlay

| Field | Value |
|---|---|
| Status | Confirmed |
| Product owner | Randy (operator, PC repair / MSP company) |
| Technical owner | Build agent for this workspace, then Randy |
| Last confirmed | 2026-11-28 |
| Decision authority | Randy resolves scope, security, and release conflicts |

The local preview runs as a standard user. The full Windows installer remains the release target. Windows worker isolation, public relay verification, and second-PC acceptance remain open.

## Executive contract

- **Problem:** The operator needs a working honeypot demonstration app for work at a PC repair and MSP company. When the operator presses Start, a timer begins and an on-screen counter tallies infiltration attempts against fake services. The same app must be reusable for recorded demonstrations.
- **Why now:** Needed as a working, secure tool first. Recorded-video use is the motivating scenario, but the operator has directed that delivery focus on a secure working app with every requested feature, not on video performance.
- **First useful release:** One Windows installer that runs on any suitable filming PC with no virtual machine and no operator-owned server. It provides five low-interaction fake services, a session timer, live connection and attempt counters, a control dashboard, and an OBS-ready overlay driven by the same live session.
- **Success measures:**
  - Functional: Start begins the timer and listeners together; Pause freezes both; Reset returns timer and counters to zero; Stop closes every listener and tunnel path. Measured by automated tests plus a live local drill with test connections.
  - Security: No fake service ever grants a shell, desktop, file share, or successful login; the listener worker runs with least privilege, has no outbound path except the chosen tunnel, and a panic stop leaves no listening sockets. Measured by negative tests, firewall-rule checks, and socket checks after Stop.
  - Portability: The same installer, installed once with admin approval, runs on a second Windows PC with no router changes and no accounts. Measured by an install-and-run check on a second device or a clean profile.
  - Honesty: Each count comes from traffic received by a listener and written to the session log. Quiet sessions stay at zero. The packaged app provides no traffic generator or way to submit findings. Synthetic traffic belongs in tests. The UI reports tunnel outages as degraded.
- **Non-goals:** No real SSH shell, RDP desktop, SMB share, FTP files, or successful authentication of any kind. No malware detonation or capture for analysis. No scanning, retaliation, or “hacking back.” No virtual machine requirement. No operator-owned cloud server requirement. No promise that real attackers will arrive inside any given take.
- **Failure conditions:** Any path from an inbound attempt to code execution, file access, credential acceptance, or network pivot on the host PC; a counter that moves without evidence; or a build that only works on the development PC.

## People

- Primary users: Randy and MSP staff operating the app during a demonstration session. One operator per PC, present for the full session.
- Secondary users: Demonstration viewers who see the dashboard or overlay output.
- Excluded users: Unattended public kiosk use; use on PCs holding live client data during an exposed session; anyone expecting a real intrusion-detection product for production networks.
- Accessibility, language, device, and connectivity needs: US English UI. Dashboard must be keyboard-operable with visible focus and readable contrast because the operator controls it live. Overlay text must remain legible at 1080p. Works behind NAT with outbound internet only; no inbound router configuration.
- Product, engineering, design, security, operations, support, and release owners: Randy is product and acceptance owner. Engineering and security implementation sit with this project until Randy assigns otherwise.
- Approvers and external stakeholders: Randy approves scope and any change to what appears on screen. No external approver for internal builds; public distribution would need separate review.

## Scope and journeys

- Critical journeys, in priority order:
  1. Install once (admin approval), launch, and reach an idle dashboard showing timer `00:00:00`, zero counters, and listeners off.
  2. Press Start: timer runs, enabled fake services listen through the sandbox, the zero-account tunnel connects or the UI plainly reports it cannot, and counters begin tallying real events.
  3. Watch the dashboard and overlay update together: elapsed time, total connections, total attempts, per-service counts, and a live event feed.
  4. Pause and resume without losing counts; Reset zeroes the session after explicit confirmation.
  5. Press Stop or Panic Stop at any moment: timer halts, tunnel and listeners close, and the UI proves nothing is still listening.
  6. Review or export the local session log after the take.
- Must-have capabilities:
  - Fake services: SSH, RDP, SMB, HTTP login, and FTP, all low-interaction only.
  - Counting: two tallies shown together — total connections and total attempts — plus a per-service breakdown. A connection is an accepted inbound TCP/HTTP arrival; an attempt is protocol interaction beyond arrival (for example a login try, auth exchange, or probe payload). Exact per-protocol rules are fixed in `PLAN.md` and tested.
  - Timer: Start, Pause, Resume, Reset, and Stop with elapsed time shared identically by dashboard and overlay.
  - Views: a full control dashboard and a transparent OBS browser-source overlay fed by one session state; the overlay never shows controls that could be clicked on stream by accident.
  - Exposure: local sandboxed listeners fronted by a managed, account-free tunnel so the app works on any network without router changes. A random tunnel port and quiet periods are accepted tradeoffs.
  - Safety controls: Panic Stop, per-service enable toggles defaulting to the five-service set, byte and time caps per connection, rate limiting, and automatic listener shutdown on worker failure.
  - Logging: every counted event is written locally with time, service, peer address, and interaction summary before the counter moves.
- Later capabilities: Optional account-based tunnel for a more stable endpoint; geographic enrichment; saved overlay themes; multi-PC session joining. None are in the first release.
- Inputs, outputs, imports, exports, and integrations: Inputs are inbound network bytes (untrusted), operator control actions, and per-PC configuration. Outputs are the dashboard, the overlay, and a local session log export (JSON/CSV). The only external integration is the account-free tunnel provider, behind a replaceable provider interface.
- Offline and degraded-mode behavior: With no internet, Start still runs listeners on loopback and the UI shows that the tunnel is offline. Counts from same-PC test traffic remain valid and labeled local.
- Migration and compatibility commitments: None. New project; the workspace scan on 2026-11-28 found an empty directory with no code, assets, or configuration to reuse.
- Canonical scoped plans, existing requirement/task IDs, and acceptance obligations to preserve during delivery: This brief is the canonical contract; `PLAN.md` translates it into milestones. No pre-existing IDs exist.

## Experience and brand

- Product name and brand voice: Working name “Honeypot Demonstration Overlay.” Plain, direct, operator-focused language. No sensational “hacker” theatrics in the control UI.
- Design references and prohibited directions: Reference is a clean broadcast lower-third: one large timer, two large counters, small per-service chips. Prohibited: fake terminal rain, skull imagery, or anything that implies real compromise is occurring.
- Existing brand guidelines, editable logos/wordmarks, logo variants, app icons, favicons, social/OG images, store artwork, illustrations, fonts, templates, and design-system files; include path/link, format, owner/license, approved use, and authoritative original: None provided. Operator decision: no company branding; keep it generic.
- Missing brand assets and creation/approval owner: App icon and installer artwork are missing; a simple generic icon will be created during scaffolding and Randy may replace it later. No logo recreation is needed because no logo is in scope.
- Color tokens; light, dark, and high-contrast behavior: Dashboard uses a light neutral theme for shop visibility. Overlay uses white text with a dark translucent backing that stays readable both directly and over video, with a transparent-background mode for OBS. High-contrast text is required in both.
- Typography, icons, density, and navigation model: System sans-serif, large tabular numerals for timer and counters, single-screen dashboard with no navigation deeper than session log review.
- Accessibility target and required evidence: Keyboard access to every control, visible focus, text contrast at WCAG AA levels for dashboard text, and no meaning carried by color alone (service chips carry text labels). Evidence is a manual keyboard pass recorded at milestone certification.
- Responsive devices, widths, orientations, and input modes: Dashboard at 1280px and up; overlay designed for 1920×1080 and 1280×720 browser sources, landscape only. Mouse and keyboard input.
- Localization and content requirements: US English only in the first release.
- Design approver: Randy.

## Product shape and supported environments

- Product type and service model: Local Windows application with two parts: a trusted control app (dashboard, overlay server, counter, log) and a sandboxed listener worker that owns every fake-service socket. Single-PC, single-operator, no accounts, no tenancy.
- Supported operating systems, architectures, browsers, devices, and assistive technologies: Windows 10/11 64-bit PCs. Dashboard and overlay render in the operator’s current Chromium-based browser or the app’s hosted view. No mobile support in the first release.
- Hosting, regions, data residency, and network constraints: Everything runs on the operator’s PC. The tunnel provider is the sole outbound dependency and must require no account and no router administration. No data leaves the PC except tunnel-carried honeypot traffic and its metadata returning to the same PC.
- Development, test, staging, production, and recovery environments: Development and test on the build PC; acceptance on one additional Windows PC to prove portability. No staging server. Recovery is reinstall plus session-log copy; the app holds no irreplaceable state.
- Tenant, account, and offline model: No tenants, no sign-in. Offline local mode works without the tunnel and is labeled as such.

## Distribution, signing, and updates

- Distribution channels: Public source on GitHub. The Windows installer remains a separate deliverable for direct distribution to filming PCs once certified.
- Installation, configuration, update, rollback, repair, and uninstall path: One installer run with admin approval creates firewall rules, configuration, and the low-privilege worker setup. Updates are a newer installer over the old one. Rollback is uninstall plus reinstall of the prior installer. Uninstall removes listeners, firewall rules, and the worker identity, and offers to keep or delete local logs.
- Artifacts requiring signatures, notarization, or store approval: None for internal direct distribution. Unsigned builds will trigger Windows SmartScreen prompts; that limitation is accepted for the first release and must be stated in the README, not hidden.
- Signing identity owner, key custody, authorized CI, rotation, and revocation: N/A for the first release — no signing identity. Any future public release must assign an identity owner before distribution; that decision is deferred and blocks public release only.
- Checksum, signature, SBOM, provenance, and offline-verification requirements: Each installer build records a SHA-256 checksum in `CHANGELOG.md` so copies across PCs can be verified by hand. SBOM and signed provenance are deferred with public distribution.
- Telemetry, crash reporting, update checks, and opt-out behavior: No telemetry, no crash reporting, no automatic update checks in the first release. The tunnel provider sees only honeypot traffic it carries.

## Data, security, privacy, and compliance

- Data classes and authoritative sources: (1) Untrusted inbound network data. The worker emits fixed labels for recognized interactions. Submitted usernames, passwords, and raw payloads are discarded. The local log is authoritative. (2) Operator session data, including timer state, counters, and configuration, stays on the PC.
- Authentication, roles, permissions, sessions, and recovery: No user authentication. OS-level roles instead: the control app runs as the operator; the listener worker runs under a dedicated low-privilege local identity created at install, with no access to operator documents and no outbound network except the tunnel. A session is one Start-to-Stop run.
- Trust boundaries and highest-impact abuse cases: The boundary that matters is between attacker-controlled bytes in the worker and everything else. Highest-impact abuses: a parser flaw yielding code execution in the worker; a crafted payload escaping into the dashboard through the log feed (script injection); counter or log forgery across the worker-to-control channel; and any pivot from the worker to the LAN. Controls are in `PLAN.md`: strict byte caps, fixed fake responses, schema-validated events over a local pipe, output encoding for every displayed field, firewall egress denial, and least-privilege execution.
- Encryption, secrets, audit, retention, deletion, backup, and restore: No secrets to encrypt. Local logs are plain files under the operator’s profile, retained until the operator deletes them, exportable for a take, and removed on request. Tunnel credentials: none, because the tunnel is account-free. Audit is the session log itself.
- Privacy, legal, licensing, and qualified-review dependencies: Both views hide peer addresses by default. The operator can show peer addresses in both views, with a persistent warning. Submitted login values can include real credentials and never enter the event channel, logs, exports, or displays. No qualified legal review has been obtained. That remains Randy’s call before any public posting. Dependency licenses must permit bundling.
- Vulnerability reporting, patching, and incident ownership: Randy owns incident decisions. If the worker misbehaves, Panic Stop, uninstall, and PC isolation are the documented response. Dependency vulnerabilities are checked by the security audit gate before each milestone.

## Architecture and dependencies

- Architectural constraints and selected style: Two-process split on one PC. Trusted process: session state machine, counter, log writer, dashboard and overlay server on localhost only. Untrusted process: five low-interaction listeners with fixed responses, launched least-privilege, reporting only schema-validated count events upward. Tunnel sits in front of listeners through a provider interface so the provider can be swapped without touching protocol code.
- Existing code, components, utilities, types, schemas, tests, configuration, documentation, infrastructure, and assets to reuse or extend: None exist. The empty-workspace scan found nothing to reuse, so all components are new and confined to this repository.
- Approved new implementations and why existing work cannot satisfy the confirmed contract: All implementation is new because the workspace is empty. Duplication risk is controlled by one canonical event schema, one session state machine, and one counter shared by both views.
- Public APIs, schemas, events, file formats, and versioning promises: Internal events and JSON/CSV exports use schema version 2 in the preview. It removes submitted login fields. Breaking changes require a schema version bump and a `CHANGELOG.md` entry.
- Required integrations, quotas, sandboxes, and failure behavior: Account-free tunnel provider; quota and uptime are best-effort by nature and outside project control. Failure behavior is explicit degraded display, never silent zero counts presented as success.
- Expected and upper-bound scale: One operator PC, five listeners, at most hundreds of events per minute in a busy take. No multi-PC aggregation in the first release.
- Build-versus-buy decisions and evidence: Build the fake-service responders (small, fixed behavior, fully testable) rather than adopting a full honeypot framework, because full frameworks aim at realistic compromise and enlarge the attack surface this project must avoid. Buy/borrow only the tunnel transport and standard platform libraries.
- Selected stack, versions, compatibility sources, and rejected alternatives: Proposed, pending brief confirmation — C# on .NET 10 (SDK 10.0.404 present on the build PC), self-contained Windows build so target PCs need no runtime install; xUnit tests. Rejected: a Python-packaged build (weaker native Windows privilege and firewall integration for the sandbox), and an Electron build (larger surface and memory footprint for five socket listeners). Versions are verified against the installed SDK before scaffolding and pinned in `PLAN.md`.

## Quality and reliability contract

- Acceptance evidence for each critical journey: Automated state-machine and counter tests for Start/Pause/Reset/Stop; protocol negative tests proving no login ever succeeds; a counted-event reconciliation test (log lines equal counter totals); and a manual two-PC portability check recorded in `PLAN.md`.
- Requirements-readiness review owner and canonical delivery-plan location: Randy reviews readiness against this brief; delivery lives in `PLAN.md` in this repository.
- Required test levels and supported-platform matrix: Unit tests for timer, counting rules, and event encoding; integration tests with local test clients speaking to each fake service; one Windows 10 and one Windows 11 run for acceptance where available, otherwise the available PC plus a documented gap.
- Red-drill scope for critical behavior and gates; safe test environments, CI/milestone/release cadence, evidence location, and owner: Drills must prove a deliberately broken counter, a deliberately successful fake login, and a deliberately unencoded log field each fail the suite, then pass again after restoration. Drills run locally and at each milestone; evidence is recorded in `PLAN.md`.
- Accessibility and visual checks: Keyboard pass on the dashboard, timer/counter legibility check at 720p and 1080p overlay sizes, and a transparent-overlay check over light and dark backing.
- Performance, resource, bundle, storage, and cost budgets: App idle memory target under 150 MB; counter display updates within one second of a logged event; log growth capped with an operator-visible warning. No paid services.
- Availability, durability, recovery, and graceful-degradation targets: The app must survive a tunnel drop and a worker crash without losing already-logged counts; recovery is automatic worker restart in the off state, requiring an explicit Start to listen again.
- Milestone, release-candidate, and production certification criteria: A milestone is complete only when its tests, red drills, security checks, and doc updates pass. “Done” for the first release means the acceptance journeys above pass on the build PC and the portability check is recorded.

## Release pipeline

- Source host, branching, review, ownership, and protected-change rules: Public GitHub repository with a `main` branch. Single maintainer flow with descriptive commits when Randy authorizes them.
- CI runners and trusted environments: The Windows quality gate, preview package build, and extracted-package smoke checks run on GitHub-hosted Windows Server 2022 and 2025. The same scripts run on the build PC.
- Commit, pull-request, merge, release, and promotion gates: The full gate set (format, lint/analyze, type/build warnings as errors, tests, security audit) must pass before an installer is built or copied to another PC.
- Artifact registry, retention, reproducibility, and traceability: Installers stay in a local `artifacts/` folder with versioned names and SHA-256 checksums in `CHANGELOG.md`. Builds are reproducible from the pinned SDK and lockfiles.
- Versioning, changelog, release notes, compatibility, and deprecation: Semantic versioning; `CHANGELOG.md` follows Keep a Changelog. Event-schema changes are called out as compatibility notes.
- Deployment and environment-promotion strategy: Manual copy of the verified installer to each filming PC. No automatic promotion.
- Migration ordering, verification, and rollback: No data migrations. Rollback is prior-installer reinstall, verified by a launch-and-idle check.
- Release approval, signing approval, rollback authority, and last-known-good artifact: Randy approves each build copied to another PC. Last-known-good is the previous installer in `artifacts/`.

## Operations, support, and lifecycle

- Logs, metrics, traces, audit events, health checks, dashboards, and alerts: The session log, the live dashboard, and a pre-flight health panel (listeners off, tunnel state, firewall rules present, worker identity correct) are the operational surface. No external alerting.
- On-call, escalation, incident, and runbook ownership: Randy. Runbook is the README troubleshooting section plus Panic Stop and uninstall steps.
- Support channels, severity levels, and response targets: Direct support to MSP staff by Randy. A suspected host exposure is highest severity: stop, isolate the PC, preserve logs, and do not reuse the PC until reviewed.
- Backup-restore and disaster-recovery exercise schedule: N/A beyond reinstall — no irreplaceable data by design.
- Capacity, cost, quota, certificate, domain, and dependency-lifecycle alerts: Dependency audit at each milestone covers end-of-life and vulnerability risk. No certificates or domains in the first release.
- Maintenance window, support lifetime, deprecation, export, deletion, and retirement plan: Maintained while the MSP uses it for demonstrations. Retirement is uninstall on each PC plus deletion of local logs and this repository.

## Delivery constraints

- Milestones and real deadlines: No contractual deadline stated. Milestones are sequenced by risk: safe local core first, tunnel exposure last.
- Team size, skills, availability, and ownership gaps: One operator-owner plus this build agent. Windows desktop and networking skills are covered; tunnel-provider limits are the known external gap.
- Budget and procurement limits: Zero paid services for the first release.
- External approvals and dependencies: Tunnel provider availability is external and best-effort. No other external approval is required for internal builds.

## Decision ledger

| Decision | State | Choice or question | Why / evidence | Owner | Due | Blocking impact |
|---|---|---|---|---|---|---|
| Fake-service set | Confirmed | SSH, RDP, SMB, HTTP login, FTP | Operator selection from core-mix option | Randy | Done | None |
| Counter rule | Confirmed | Show connections and attempts together, plus per-service counts | Operator selection; keeps the on-screen claim honest | Randy | Done | None |
| Views | Confirmed | Dashboard and OBS overlay from one session | Operator selection | Randy | Done | None |
| Exposure layout | Confirmed | Local sandboxed listeners behind a managed account-free tunnel; no VM; no operator-owned server | Operator rejected local VM and VPS relay, then selected local sandbox behind managed tunnel; must work anywhere with no dependency | Randy | Done | Tunnel integration after local core |
| Tunnel accounts | Confirmed | Zero accounts only; random ports and quiet periods accepted | Operator selection after tradeoff was stated | Randy | Done | No hit-rate guarantee; see open item |
| Host safety | Confirmed | Personal and shop PCs must never be compromised; least-privilege worker, no real access, panic stop | Operator stated the PC cannot be compromised; design answers with two-process sandbox | Randy | Done | Gates every milestone |
| Live detail on screen | Updated for 0.1.1 preview | Peer addresses on demand, with a warning. Fixed interaction labels in both modes. | Submitted login values can include real credentials. Dropped at worker boundary in schema v2. | Build agent | 2026-11-28 | Peer display toggle ships in preview |
| Local preview distribution | Implemented | Unsigned self-contained Windows x64 ZIP for loopback demonstrations | Build PC has a standard-user session. Worker isolation, verified relay, and clean-PC MSI checks remain release gates. | Build agent | 2026-11-28 | Full release remains open |
| Source and hosted CI | Confirmed | Public GitHub source repository with Windows runner checks | Randy authorized source publication and hosted testing. | Randy | 2026-11-28 | Installer certification remains open |
| Findings provenance | Confirmed | Passive decoys. Display and export actual listener observations. Generate test traffic only in tests. | Randy clarified that simulated findings and production test controls are out of scope. | Randy | 2026-11-28 | Applies to local preview and full release |
| Install model | Confirmed | Installer EXE with one-time admin approval, one app on any PC | Operator selection | Randy | Done | None |
| Session shape | Confirmed | Short operator-present sessions with Start/Pause/Reset/Stop | Operator selection | Randy | Done | None |
| Branding | Confirmed | Generic, no company branding | Operator selection | Randy | Done | None |
| Stack | Assumed | C# on .NET 10, xUnit, self-contained Windows build | SDK 10.0.404 present; strongest native Windows sandbox and firewall fit; verified again at scaffolding | Build agent | At scaffolding | Blocks scaffolding until brief confirmation |
| Tunnel provider | Open, non-blocking for local build | Which account-free provider carries five TCP services acceptably? | Provider terms and port behavior must be verified against the live service before exposure ships | Build agent | Before exposure milestone | Blocks live-internet milestone only |
| Code signing | Open, deferred | No signing identity in first release | Accepted SmartScreen limitation for internal distribution | Randy | Before any public release | Blocks public release only |
| Legal review of live detail | Open, deferred | No qualified review obtained | Operator chose full live detail with recorded risk | Randy | Before any public posting | Blocks public posting decision only |

## Readiness confirmation

- [x] Primary user, problem, first release, success measures, and non-goals are confirmed.
- [x] Critical journeys and supported environments are confirmed.
- [x] Existing branding items and authoritative originals are inventoried; missing assets, accessibility, and responsive targets are confirmed or N/A.
- [x] Existing code, components, configuration, documentation, and assets have been scanned; reuse/extension decisions and justified new work are recorded.
- [x] Service, distribution, signing, and update models are confirmed or N/A.
- [x] Data, authentication, security, privacy, and compliance boundaries are confirmed or assigned to qualified review.
- [x] Release, promotion, rollback, operations, support, and retirement owners are confirmed or N/A.
- [x] Test evidence and red-drill scope, environments, and ownership are defined; unimplemented or deferred checks remain open verification work.
- [x] No open decision blocks stack selection or initial implementation. (Tunnel-provider verification remains and blocks only the exposure milestone.)

**Confirmation:** Randy, 2026-11-28 — confirmed as written via the brief-confirmation prompt.
