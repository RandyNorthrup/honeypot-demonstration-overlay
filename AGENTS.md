# Agent instructions — Honeypot Demonstration Overlay

Canonical project rules. Other tool adapters (`CLAUDE.md`, `.github/copilot-instructions.md`) point here; do not copy these rules into competing files.

## Contract first

- `PROJECT_BRIEF.md` is the confirmed product contract. Update it whenever scope, security, distribution, or release decisions change, and record the change in its decision ledger.
- `PLAN.md` holds milestones, gates, and evidence. A milestone is complete only when its certification checklist passes.

## Work sequence

1. Scan: search by path, symbol, behavior, and responsibility before every change. Inventory existing code, tests, config, docs, and assets.
2. Reuse or extend the canonical implementation. One session state machine, one counter, one event schema, one HTML encoder.
3. Create new code only when existing work cannot satisfy the confirmed brief. Record why in `PLAN.md`.

## Code standards

- US English in all prose, comments, and UI text.
- No unexplained magic numbers or strings; use named constants and the counting rules in `PLAN.md`.
- No dead code, unused exports, or commented-out legacy code.
- No silent fallbacks or fake success. A degraded tunnel, worker, or log state is displayed as degraded.
- Attacker-controlled data is untrusted everywhere. Display only through `TextEncoder` on the server and `textContent` in the browser.
- Log first, count second. No counter moves without a written log event.

## Quality gates

Run before calling any change done:

```powershell
.\scripts\quality.ps1
```

That is format verification, Release build with warnings as errors, the full test run, and the vulnerable-package audit. A gate that has never been seen to fail is not trusted: keep red drills (intentional defect, expected failure, exact restoration, green again) for changed behavior and record evidence in `PLAN.md`.

## Security

- Fake services never grant a shell, desktop, share, file, or successful login. Negative tests prove it.
- Least privilege by default; the listener worker and trusted app stay separate processes.
- No real credentials, client data, or secrets in code, tests, logs, or docs. Test payloads use reserved example values.
- Tunnel failure never falls back to direct network exposure.

## Commits

Commit only when Randy asks for commits in that session. Describe what shipped in `CHANGELOG.md`; never record planned behavior as shipped.
