# Honeypot Demonstration Overlay

A Windows honeypot with five decoy services. The dashboard and transparent OBS browser source share one timer, two counters, and a live event feed. Connections and protocol attempts come from traffic observed by the listeners and written to the session log. A quiet session stays at zero. This build is a **loopback-only preview**. The worker runs under the current Windows account. Public tunnel and sandbox-required configurations block Start before starting a worker.

## Run the preview

1. Build the preview with `.\scripts\package-local.ps1` and extract the ZIP from `artifacts`.
2. Run `Honeypot.App.exe` as a standard user. Keep its console window open. The preview includes its .NET runtime.
3. Open `http://127.0.0.1:5080/` for control. Add `http://127.0.0.1:5080/overlay` as an OBS Browser Source at 1920×1080 or 1280×720.
4. Choose the decoy services and press **Start** to listen for traffic. The dashboard shows which loopback ports are active.

Windows may show a SmartScreen prompt for this unsigned build. The packaging script prints the SHA-256 so you can verify a copy of that build.

| Service | Loopback port | Counted interaction |
|---|---:|---|
| SSH | 2222 | Client version line |
| RDP | 33389 | X.224 negotiation |
| SMB | 18445 | SMB negotiate command |
| HTTP | 18080 | Recognized HTTP request, including an incoming POST to `/login` |
| FTP | 2121 | Command verb, including USER and PASS |

**Pause** closes listeners and freezes the timer and counts. **Resume** keeps the current take. **Stop** and **Panic Stop** close listeners and retain the totals. **Reset** requires confirmation in the dashboard and closes listeners before clearing the display. The dashboard confirms when Windows reports the selected ports closed.

## Logs and display privacy

- Both views hide peer addresses by default. The dashboard checkbox shares peer addresses with both views and shows a warning while enabled.
- The worker reports fixed interaction labels. Login values and raw payloads are discarded. The session log is written before an event enters the feed or increments a counter.
- Export JSON or CSV for the current take from the dashboard. The log remains available after Stop or Reset and the next Start creates a new take file.
- Files remain under `%LOCALAPPDATA%\HoneypotOverlay\logs`. Each take is capped at 8 MiB. A log write failure pauses the take, shuts down listeners, and shows a warning. Delete local log files when they are no longer needed.
- Older Muse logs may contain submitted values. The preview does not read or migrate them.

## Development and verification

From the source folder, on Windows with .NET SDK 10.0.404:

```powershell
.\scripts\quality.ps1
dotnet run --project src/Honeypot.App/Honeypot.App.csproj -c Release --no-launch-profile
```

The quality script builds the full solution, including the worker, and runs format checks, tests, and the NuGet audit. After closing the app and freeing the demonstration ports, build and test a fresh preview:

```powershell
.\scripts\package-local.ps1
.\scripts\smoke-local.ps1 -AppDirectory '<path to extracted preview>'
```

[Windows CI](https://github.com/RandyNorthrup/honeypot-demonstration-overlay/actions/workflows/windows-ci.yml) runs the quality gate and exercises a fresh preview ZIP on GitHub-hosted Windows Server 2022 and 2025 runners. The test client sends loopback probes only during verification.

If a port is occupied, health shows the failed start. Close the other program or deselect the service before retrying. When the views display a disconnected message, check the app window and open the loopback URL again.

[PROJECT_BRIEF.md](PROJECT_BRIEF.md) records the release contract. [PLAN.md](PLAN.md) records verification evidence and release blockers.
