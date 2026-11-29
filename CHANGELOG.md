# Changelog

All notable changes to this project are recorded here. Format follows Keep a Changelog; versions follow semantic versioning.

## [Unreleased]

- Added GitHub Actions coverage on Windows Server 2022 and 2025 for the quality gate and extracted-package smoke tests.

## [0.1.2] — 2026-11-28

- Removed the HTTP decoy's built-in demonstration button. Its responses have empty bodies. The dashboard and overlay label the counter as protocol attempts.
- Verified that a running session stays at zero without listener traffic, the event feed rejects writes, and each actual HTTP request matches the logged evidence.
- `HoneypotOverlay-0.1.2-local-preview-win-x64.zip` SHA-256 `4f48a0ac14a3d9c248941f25fcb2e3d582ff1aff5f35e10c76b5ae61b17c74d3`.

## [0.1.1] — 2026-11-28

- Built and verified the self-contained Windows x64 loopback preview. The dashboard and OBS source share the timer, counters, status, and live events for five selectable fake services.
- Reset, Stop, and Panic Stop close the worker and check the selected ports. Unexpected worker exit pauses the take. The worker also exits if its parent dies.
- Added separate logs for each take, a visible 8 MiB take limit, JSON and CSV export, and a peer address toggle shared by both views. Event schema v2 drops submitted login values. Existing v1 files remain in place.
- The preview blocks tunnel and sandbox-required Start. Windows isolation and clean-PC installer certification remain release gates.
- `HoneypotOverlay-0.1.1-local-preview-win-x64.zip` SHA-256 `fc854fef3fb5e435700afcfc4c5f6d6680b31af9b3fe35e074b5d378252c53ee`.

## [Muse handoff]

### Added

- Confirmed product brief and milestone plan for the honeypot demonstration overlay (2026-11-28).
- Milestone 1 session core: timer state machine (Start, Pause, Resume, Stop, Reset), log-first counters with per-service totals, versioned event schema, and a single HTML encoder for untrusted text.
- Trusted app host serving the control dashboard, transparent OBS overlay, state API, and live updates on `127.0.0.1:5080`, with the local-only exposure state shown plainly.
- Quality gate script (`scripts/quality.ps1`): format verification, Release build with warnings as errors, tests, and package audit.
- Red-drill evidence that counting order is enforced: counting before logging fails two counting tests; restoring log-first order returns all 11 tests to green.
