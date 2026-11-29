using System.Net;
using System.Text;
using System.Text.Json;
using Honeypot.Core;

namespace Honeypot.App;

/// <summary>Hosts the loopback dashboard, OBS overlay, and synchronized session controls.</summary>
internal static class Program
{
    private const int DashboardPort = 5080;
    private const string ControlHeader = "X-Honeypot-Control";
    private static readonly string DashboardHost = $"127.0.0.1:{DashboardPort}";
    private static readonly TimeSpan UpdateInterval = TimeSpan.FromMilliseconds(500);
    private static readonly string[] Services = Enum.GetNames<HoneypotService>();

    private static async Task Main(string[] args)
    {
        var builder = WebApplication.CreateBuilder(args);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Configure(new ConfigurationBuilder().Build());
            options.Listen(IPAddress.Loopback, DashboardPort);
            options.Limits.MaxRequestBodySize = 1024;
        });

        var logDirectory = builder.Configuration["log-directory"] ??
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HoneypotOverlay", "logs");
        var log = new SessionLog(logDirectory);
        var session = new Session(TimeProvider.System, log.Append);
        var worker = new WorkerSupervisor(session, builder.Environment.ContentRootPath);
        var tunnel = PreviewConfiguration.Load(builder.Environment.ContentRootPath);
        var showPeer = false;
        using var control = new SemaphoreSlim(1);
        var app = builder.Build();

        object State()
        {
            var snapshot = session.Snapshot();
            var status = worker.Status;
            var logStatus = log.Status;
            var peerVisible = Volatile.Read(ref showPeer);
            return new
            {
                timerState = snapshot.TimerState.ToString(),
                elapsed = TimeFormat.FormatElapsed(snapshot.Elapsed),
                snapshot.TotalConnections,
                snapshot.TotalAttempts,
                byService = snapshot.ByService.ToDictionary(pair => pair.Key.ToString(), pair => pair.Value, StringComparer.Ordinal),
                listenersState = status.State.ToString(),
                listenersDetail = status.Detail,
                workerIdentity = status.Identity,
                boundPorts = status.State == WorkerState.Running ? status.Ports : null,
                stopVerified = status.StopVerified,
                tunnelState = tunnel.StartBlock is null ? "Offline" : "Blocked",
                tunnelDetail = tunnel.Detail,
                logAvailable = logStatus.Available,
                logDetail = logStatus.Issue,
                showPeer = peerVisible,
                recent = snapshot.RecentEvents.Select(entry => new
                {
                    entry.TimestampUtc,
                    service = entry.Service.ToString(),
                    kind = entry.Kind.ToString(),
                    entry.Interaction,
                    peer = peerVisible ? entry.PeerAddress : null,
                }),
            };
        }

        app.Use(async (context, next) =>
        {
            if (!string.Equals(context.Request.Host.Value, DashboardHost, StringComparison.OrdinalIgnoreCase) ||
                context.Connection.RemoteIpAddress is not { } remote || !IPAddress.IsLoopback(remote))
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.XContentTypeOptions = "nosniff";
            context.Response.Headers.ContentSecurityPolicy =
                "default-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'";
            await next(context).ConfigureAwait(false);
        });

        app.MapGet("/", () => Results.Content(DashboardPage.Html, "text/html; charset=utf-8"));
        app.MapGet("/overlay", () => Results.Content(OverlayPage.Html, "text/html; charset=utf-8"));
        app.MapGet("/view.js", () => Results.Content(LiveView.Script, "text/javascript; charset=utf-8"));
        app.MapGet("/api/state", () => Results.Json(State()));
        app.MapGet("/api/health", () => Results.Json(State()));
        app.MapPost("/api/control/{action}", async (string action, HttpRequest request) =>
        {
            var origin = request.Headers.Origin;
            if (request.Headers[ControlHeader] != "1" ||
                (origin.Count != 0 && origin != $"http://{DashboardHost}"))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }

            string[]? selection = null;
            if (action is "start" or "resume")
            {
                try
                {
                    selection = await request.ReadFromJsonAsync<string[]>(request.HttpContext.RequestAborted).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is JsonException or InvalidOperationException)
                {
                    return Results.BadRequest(new { error = "Send a JSON array of service names." });
                }

                if (selection is null || selection.Length == 0 ||
                    selection.Distinct(StringComparer.Ordinal).Count() != selection.Length ||
                    selection.Except(Services, StringComparer.Ordinal).Any())
                {
                    return Results.BadRequest(new { error = "Choose at least one supported service." });
                }
            }

            await control.WaitAsync(request.HttpContext.RequestAborted).ConfigureAwait(false);
            try
            {
                var timer = session.Snapshot().TimerState;
                switch (action)
                {
                    case "start":
                    case "resume":
                        var start = action == "start";
                        if (timer != (start ? SessionTimerState.Idle : SessionTimerState.Paused))
                        {
                            return Results.Conflict(new { error = $"Cannot {action} while the timer is {timer}." });
                        }

                        if (tunnel.StartBlock is { } blocked)
                        {
                            return Results.Conflict(new { error = blocked });
                        }

                        if (!start && log.Status.Issue is { } logIssue)
                        {
                            return Results.Conflict(new { error = logIssue });
                        }

                        await worker.StartAsync(selection!.Select(Enum.Parse<HoneypotService>).ToArray(), () =>
                        {
                            if (start)
                            {
                                log.Begin();
                                session.StartNew();
                            }
                            else
                            {
                                session.Resume();
                            }
                        }).ConfigureAwait(false);
                        var status = worker.Status;
                        if (status.State != WorkerState.Running)
                        {
                            return Results.Conflict(new { error = log.Status.Issue ?? status.Detail });
                        }

                        break;
                    case "pause":
                        if (timer != SessionTimerState.Running)
                        {
                            return Results.Conflict(new { error = "Pause requires a running session." });
                        }

                        await worker.StopAsync().ConfigureAwait(false);
                        if (session.Snapshot().TimerState == SessionTimerState.Running)
                        {
                            session.Pause();
                        }

                        break;
                    case "stop":
                    case "panic":
                    case "reset":
                        await worker.StopAsync().ConfigureAwait(false);
                        if (action == "reset")
                        {
                            session.Reset();
                        }
                        else if (session.Snapshot().TimerState != SessionTimerState.Idle)
                        {
                            session.Stop();
                        }

                        break;
                    case "show-peer":
                    case "hide-peer":
                        Volatile.Write(ref showPeer, action == "show-peer");
                        break;
                    default:
                        return Results.BadRequest(new { error = "Unknown control action." });
                }

                return Results.Json(State());
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or TimeoutException)
            {
                return Results.Conflict(new { error = log.Status.Issue ?? "Worker control failed. Check listener status." });
            }
            finally
            {
                control.Release();
            }
        });

        app.MapGet("/api/log/{format}", (string format) =>
        {
            if (format is not ("json" or "csv"))
            {
                return Results.NotFound();
            }

            try
            {
                var content = log.Export(format);
                return content is null ? Results.NotFound() : Results.File(Encoding.UTF8.GetBytes(content),
                    format == "json" ? "application/json" : "text/csv; charset=utf-8", $"honeypot-take.{format}");
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
            {
                return Results.Problem("Could not read the current take's log.");
            }
        });

        app.MapGet("/api/events", async (HttpContext context) =>
        {
            context.Response.ContentType = "text/event-stream";
            using var timer = new PeriodicTimer(UpdateInterval);
            var last = string.Empty;
            try
            {
                do
                {
                    var payload = JsonSerializer.Serialize(State(), SessionLog.JsonOptions);
                    if (payload == last)
                    {
                        continue;
                    }

                    last = payload;
                    await context.Response.WriteAsync($"data: {payload}\n\n", context.RequestAborted).ConfigureAwait(false);
                    await context.Response.Body.FlushAsync(context.RequestAborted).ConfigureAwait(false);
                }
                while (await timer.WaitForNextTickAsync(context.RequestAborted).ConfigureAwait(false));
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
            {
                // The browser closed or reconnected the event stream.
            }
        });

        try
        {
            await app.RunAsync().ConfigureAwait(false);
        }
        finally
        {
            await worker.StopAsync().ConfigureAwait(false);
        }
    }
}
