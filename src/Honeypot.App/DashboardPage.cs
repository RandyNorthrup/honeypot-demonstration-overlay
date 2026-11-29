namespace Honeypot.App;

/// <summary>Operator dashboard markup. Dynamic content uses textContent.</summary>
internal static class DashboardPage
{
    internal const string Html = """
        <!DOCTYPE html>
        <html lang="en-US">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Honeypot Demonstration Dashboard</title>
        <style>
          :root { color-scheme: light; font: 100%/1.5 "Segoe UI", system-ui, sans-serif; }
          body { margin: 0; background: #f1f2ef; color: #202522; }
          main { max-width: 58rem; margin: auto; padding: clamp(1rem, 4vw, 2rem); }
          header, .summary, .controls, .options, .log-links { display: flex; flex-wrap: wrap; gap: .65rem 1rem; align-items: center; }
          header { justify-content: space-between; }
          h1 { font-size: clamp(1.25rem, 4vw, 1.8rem); margin: 0; }
          h2 { font-size: 1.125rem; margin: 1.2rem 0 .4rem; }
          p { margin: .35rem 0; }
          .panel { margin: 1rem 0; background: #fff; padding: clamp(.75rem, 3vw, 1.4rem); border: 1px solid #c5cbc6; border-radius: .6rem; }
          .summary { justify-content: space-between; }
          .timer, .count { font-variant-numeric: tabular-nums; display: block; }
          .timer { font-size: clamp(2rem, 9vw, 5rem); line-height: 1.15; font-weight: 750; color: #174739; }
          .count { font-size: 1.9rem; line-height: 1.2; }
          .muted { color: #45514a; }
          .warning { color: #862817; font-weight: 650; }
          button { min-height: 2.75rem; padding: .45rem 1rem; background: #eee; color: #202522; border: 1px solid #8b948e;
            border-radius: .3rem; font: inherit; font-weight: 650; cursor: pointer; }
          button:disabled { opacity: .62; cursor: default; }
          button.primary { background: #19573f; color: white; }
          button.panic { background: #9e332a; color: white; }
          :focus-visible { outline: .18rem solid #1551a2; outline-offset: .16rem; }
          fieldset { margin: .7rem 0; border: 0; padding: 0; }
          legend { font-weight: 650; margin-bottom: .35rem; }
          label { min-height: 2rem; display: inline-flex; align-items: center; gap: .3rem; cursor: pointer; }
          input { width: 1.1rem; height: 1.1rem; accent-color: #19573f; }
          #ports, #chips, #feed { overflow-wrap: anywhere; }
          #feed { margin: .4rem 0 0; padding-inline-start: 1.5rem; }
          a { color: #144b9a; }
          [hidden] { display: none !important; }
        </style>
        </head>
        <body>
        <main>
          <header><h1>Honeypot demonstration</h1><span id="state" role="status">Ready</span></header>
          <section class="panel" aria-label="Session overview">
            <div class="summary">
              <div>Elapsed <strong class="timer" id="elapsed">00:00:00</strong></div>
              <div>Connections <strong class="count" id="connections">0</strong></div>
              <div>Protocol attempts <strong class="count" id="attempts">0</strong></div>
            </div>
            <p id="chips" class="muted" aria-label="Per-service connections and attempts"></p>
            <p id="status" role="status">Connecting to the local app.</p>
            <p id="ports" class="muted"></p>
          </section>
          <section aria-label="Session controls">
            <fieldset id="services">
              <legend>Fake services</legend>
              <div class="options">
                <label><input name="service" type="checkbox" value="Ssh" checked> SSH</label>
                <label><input name="service" type="checkbox" value="Rdp" checked> RDP</label>
                <label><input name="service" type="checkbox" value="Smb" checked> SMB</label>
                <label><input name="service" type="checkbox" value="Http" checked> HTTP</label>
                <label><input name="service" type="checkbox" value="Ftp" checked> FTP</label>
              </div>
            </fieldset>
            <div class="controls" id="controls">
              <button type="button" id="start" class="primary" disabled>Start</button>
              <button type="button" id="pause" disabled>Pause</button>
              <button type="button" id="resume" disabled>Resume</button>
              <button type="button" id="stop" disabled>Stop</button>
              <button type="button" id="reset" disabled>Reset</button>
              <button type="button" id="panic" class="panic">Panic Stop</button>
            </div>
            <p id="message" role="status"></p>
          </section>
          <section class="panel" aria-labelledby="event-heading">
            <h2 id="event-heading">Live events</h2>
            <label><input id="peer" type="checkbox"> Show peer addresses on both views</label>
            <p id="privacy" class="warning" role="status" hidden>Live detail is on. Peer addresses appear in the OBS overlay.</p>
            <p id="log-warning" class="warning" role="status" hidden></p>
            <ul id="feed"><li>No events yet.</li></ul>
            <div class="log-links" id="export" hidden>
              <a href="/api/log/json" download>Export JSON</a>
              <a href="/api/log/csv" download>Export CSV</a>
            </div>
          </section>
          <h2>Health</h2>
          <p id="health" class="muted">Checking listener status.</p>
          <a href="/overlay">Open OBS overlay</a>
        </main>
        <script src="/view.js"></script>
        </body>
        </html>
        """;
}
