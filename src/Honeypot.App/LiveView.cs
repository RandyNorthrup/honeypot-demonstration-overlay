namespace Honeypot.App;

/// <summary>Shared rendering for the dashboard and OBS source.</summary>
internal static class LiveView
{
    internal const string Script = """
        const byId = (id) => document.getElementById(id);
        const dashboard = Boolean(byId('controls'));
        let state;
        let connected = false;
        let pending = false;

        function setText(id, value) {
          const element = byId(id);
          const text = String(value);
          if (element.textContent !== text) element.textContent = text;
        }

        function updateControls() {
          if (!dashboard) return;
          const timer = state?.timerState;
          const blocked = state?.tunnelState === 'Blocked';
          const selected = Array.from(document.querySelectorAll('[name="service"]:checked'));
          const unavailable = pending || !connected;
          byId('start').disabled = unavailable || timer !== 'Idle' || blocked || selected.length === 0;
          byId('pause').disabled = unavailable || timer !== 'Running';
          byId('resume').disabled = unavailable || timer !== 'Paused' || blocked || Boolean(state?.logDetail) || selected.length === 0;
          byId('stop').disabled = unavailable || timer === 'Idle';
          byId('reset').disabled = unavailable;
          byId('services').disabled = pending || timer === 'Running';
          byId('peer').disabled = unavailable;
        }

        function render(snapshot) {
          state = snapshot;
          setText('elapsed', state.elapsed);
          setText('state', state.timerState === 'Idle' ? 'Ready' : state.timerState);
          setText('connections', state.totalConnections);
          setText('attempts', state.totalAttempts);
          const connectionState = connected ? '' : ' · View disconnected';
          setText('status', state.listenersDetail + ' ' + state.tunnelDetail + connectionState);
          const chips = Object.entries(state.byService).map(([name, count]) =>
            name.toUpperCase() + ' ' + count.connections + ' / ' + count.attempts);
          setText('chips', chips.join('  ·  '));
          byId('privacy').hidden = !state.showPeer;
          byId('log-warning').hidden = !state.logDetail;
          setText('log-warning', state.logDetail || '');
          const entries = state.recent.slice(dashboard ? -12 : -3).reverse();
          const labels = entries.map((entry) =>
            new Date(entry.timestampUtc).toLocaleTimeString('en-US') + ' · ' + entry.service.toUpperCase() +
            ' · ' + entry.interaction + (entry.peer ? ' · ' + entry.peer : ''));
          if (labels.length === 0) labels.push('No events yet.');
          const feed = byId('feed');
          if (JSON.stringify(labels) !== feed.dataset.labels) {
            feed.dataset.labels = JSON.stringify(labels);
            feed.replaceChildren(...labels.map((label) => {
              const item = document.createElement('li');
              item.textContent = label;
              return item;
            }));
          }

          if (dashboard) {
            byId('peer').checked = state.showPeer;
            byId('export').hidden = !state.logAvailable;
            setText('health', 'Worker: ' + (state.workerIdentity || state.listenersState) +
              ' · Sandbox: unavailable in local preview' +
              (state.stopVerified ? ' · Listener ports verified closed' : ''));
            const ports = Object.entries(state.boundPorts || {}).map(([name, port]) => name.toUpperCase() + ' ' + port);
            setText('ports', ports.length ? 'Loopback ports · ' + ports.join(' · ') : '');
            updateControls();
          }
        }

        async function sendControl(action) {
          if (action === 'reset' && !window.confirm('Stop listeners and reset the timer and counters? The take log is kept.')) return;
          const starting = action === 'start' || action === 'resume';
          const isPanic = action === 'panic';
          if (pending && !isPanic) return;
          if (!isPanic) pending = true;
          updateControls();
          try {
            const headers = { 'X-Honeypot-Control': '1' };
            const options = { method: 'POST', headers };
            if (starting) {
              headers['Content-Type'] = 'application/json';
              options.body = JSON.stringify(Array.from(document.querySelectorAll('[name="service"]:checked'), input => input.value));
            }
            const response = await fetch('/api/control/' + action, options);
            if (!response.ok) {
              const error = await response.json().catch(() => ({}));
              setText('message', error.error || 'Control failed (' + response.status + ').');
              if (state) byId('peer').checked = state.showPeer;
              return;
            }
            render(await response.json());
            setText('message', isPanic ? 'Panic stop requested. Check listener status.' : '');
          } catch {
            setText('message', 'Could not reach the local app.');
            if (state) byId('peer').checked = state.showPeer;
          } finally {
            if (!isPanic) pending = false;
            updateControls();
          }
        }

        if (dashboard) {
          for (const action of ['start', 'pause', 'resume', 'stop', 'reset', 'panic']) {
            byId(action).addEventListener('click', () => { void sendControl(action); });
          }
          byId('services').addEventListener('change', updateControls);
          byId('peer').addEventListener('change', (event) => {
            void sendControl(event.target.checked ? 'show-peer' : 'hide-peer');
          });
          updateControls();
        }

        const source = new EventSource('/api/events');
        source.onmessage = (event) => {
          connected = true;
          render(JSON.parse(event.data));
        };
        source.onerror = () => {
          connected = false;
          if (state) render(state);
          else setText('status', 'Could not reach the local app. Reconnecting.');
          updateControls();
        };
        """;
}
