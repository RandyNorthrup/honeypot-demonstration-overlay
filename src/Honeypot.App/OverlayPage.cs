namespace Honeypot.App;

/// <summary>Transparent OBS overlay with a readable backing and no controls.</summary>
internal static class OverlayPage
{
    internal const string Html = """
        <!DOCTYPE html>
        <html lang="en-US">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Honeypot Demonstration Overlay</title>
        <style>
          html, body { margin: 0; background: transparent; font: 100%/1.4 "Segoe UI", system-ui, sans-serif; }
          main { box-sizing: border-box; width: min(100%, 38rem); background: #151a17; color: #f4f6f2;
            border-radius: .45rem; padding: clamp(.7rem, 2vw, 1rem); overflow-wrap: anywhere; }
          header, .summary { display: flex; gap: .4rem 1.3rem; flex-wrap: wrap; justify-content: space-between; align-items: center; }
          h1 { font-size: 1rem; margin: 0; }
          .timer, .count { display: block; font-variant-numeric: tabular-nums; }
          .timer { font-size: clamp(2rem, 7vw, 4rem); color: #85dfb4; }
          .count { font-size: clamp(1.35rem, 3vw, 2rem); }
          p { margin: .3rem 0; }
          ul { list-style: none; padding: 0; margin: .4rem 0 0; }
          .warning { color: #ffd089; }
          .status { color: #d1e4d9; }
        </style>
        </head>
        <body>
        <main>
          <header><h1>Honeypot</h1><span id="state">Ready</span></header>
          <div class="summary">
            <div>Elapsed <strong class="timer" id="elapsed">00:00:00</strong></div>
            <div>Connections <strong class="count" id="connections">0</strong></div>
            <div>Protocol attempts <strong class="count" id="attempts">0</strong></div>
          </div>
          <p id="chips" aria-label="Per-service connections and attempts"></p>
          <p id="status" class="status" role="status">Connecting to the local app.</p>
          <p id="privacy" class="warning" role="status" hidden>Live detail on. Peer addresses visible.</p>
          <p id="log-warning" class="warning" role="status" hidden></p>
          <ul id="feed" aria-label="Recent events"><li>No events yet.</li></ul>
        </main>
        <script src="/view.js"></script>
        </body>
        </html>
        """;
}
