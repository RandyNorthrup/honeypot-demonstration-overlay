[CmdletBinding()]
param([Parameter(Mandatory)][string]$AppDirectory)

$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $AppDirectory).Path
$testPorts = 5080, 2121, 2222, 18080, 18445, 33389
if (Get-NetTCPConnection -State Listen -LocalPort $testPorts -ErrorAction SilentlyContinue) {
    throw 'Stop apps already using the demo ports before running the smoke check.'
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ("honeypot-smoke-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp | Out-Null
$logs = Join-Path $temp 'logs'
$baseUrl = 'http://127.0.0.1:5080'
$headers = @{ 'X-Honeypot-Control' = '1' }
$app = $null

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Wait-Condition([scriptblock]$Check, [string]$Failure) {
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        if (& $Check) { return }
        Start-Sleep -Milliseconds 125
    }
    throw $Failure
}

function Get-State {
    Invoke-RestMethod "$baseUrl/api/state" -TimeoutSec 2
}

function Send-Control([string]$Action, [string[]]$Services) {
    $request = @{ Uri = "$baseUrl/api/control/$Action"; Method = 'Post'; Headers = $headers; TimeoutSec = 10 }
    if ($Services) {
        $request.ContentType = 'application/json'
        $request.Body = ConvertTo-Json -InputObject $Services -Compress
    }
    Invoke-RestMethod @request
}

function Get-TestListener {
    Get-NetTCPConnection -State Listen -LocalPort ($testPorts | Where-Object { $_ -ne 5080 }) -ErrorAction SilentlyContinue
}

function Invoke-TestStartup {
    $arguments = '--log-directory "' + $logs + '" --contentRoot "' + $temp + '"'
    $start = @{
        FilePath = Join-Path $source 'Honeypot.App.exe'
        ArgumentList = $arguments
        WorkingDirectory = $source
        WindowStyle = 'Hidden'
        PassThru = $true
    }
    $script:app = Start-Process @start
    Wait-Condition {
        try { (Get-State).timerState -eq 'Idle' } catch { $false }
    } 'Dashboard did not start.'
}

function Invoke-TestShutdown {
    if ($null -ne $script:app -and -not $script:app.HasExited) {
        $script:app.Kill()
        if (-not $script:app.WaitForExit(5000)) { throw 'Timed out stopping the test app.' }
    }
    $script:app = $null
}

try {
    Invoke-TestStartup
    $state = Get-State
    Assert-Condition ($state.tunnelState -eq 'Offline' -and $state.totalAttempts -eq 0) 'Invalid idle state.'
    Assert-Condition ((Invoke-WebRequest "$baseUrl/").StatusCode -eq 200) 'Dashboard unavailable.'
    Assert-Condition ((Invoke-WebRequest "$baseUrl/overlay").StatusCode -eq 200) 'Overlay unavailable.'
    $refused = Invoke-WebRequest "$baseUrl/api/control/panic" -Method Post -SkipHttpErrorCheck
    Assert-Condition ($refused.StatusCode -eq 403) 'Control accepted without its local header.'
    $originHeaders = $headers + @{ Origin = 'https://example.test' }
    $refused = Invoke-WebRequest "$baseUrl/api/control/panic" -Headers $originHeaders -Method Post -SkipHttpErrorCheck
    Assert-Condition ($refused.StatusCode -eq 403) 'Control accepted an unrelated origin.'
    $refused = Invoke-WebRequest "$baseUrl/api/state" -Headers @{ Host = 'example.test:5080' } -SkipHttpErrorCheck
    Assert-Condition ($refused.StatusCode -eq 400) 'State accepted an unrelated host.'
    Write-Output 'PASS idle, both pages, control header, origin, and Host checks'

    $state = Send-Control start @('Http')
    Assert-Condition ($state.timerState -eq 'Running' -and $state.boundPorts.Http -eq 18080) 'HTTP-only Start failed.'
    Start-Sleep -Milliseconds 1200
    $state = Get-State
    Assert-Condition ($state.elapsed -ne '00:00:00') 'The quiet session timer did not advance.'
    Assert-Condition ($state.totalConnections -eq 0 -and $state.totalAttempts -eq 0 -and $state.recent.Count -eq 0) 'The quiet session reported a finding without listener traffic.'
    $eventPost = Invoke-WebRequest "$baseUrl/api/events" -Method Post -Headers $headers -SkipHttpErrorCheck
    Assert-Condition ($eventPost.StatusCode -eq 405) 'The app accepted a request to submit a finding.'
    Write-Output 'PASS quiet session stays at zero and the event feed rejects writes'
    $sockets = @(Get-TestListener)
    Assert-Condition ($sockets.Count -eq 1 -and $sockets[0].LocalAddress -eq '127.0.0.1') 'Service selection or loopback binding was incorrect.'
    $workerProcess = Get-Process -Id $sockets[0].OwningProcess
    $testLogin = @{ Uri = 'http://127.0.0.1:18080/login'; Method = 'Post'; Body = 'username=example-user&password=example-value' }
    $response = Invoke-WebRequest @testLogin -SkipHttpErrorCheck
    Assert-Condition ($response.StatusCode -eq 403 -and $response.RawContentLength -eq 0) 'Login did not receive a passive denial.'
    Wait-Condition {
        $current = Get-State
        $current.totalConnections -eq 1 -and $current.totalAttempts -eq 1
    } 'Live totals did not reconcile.'
    $state = Get-State
    Assert-Condition ($state.recent.Count -eq 2 -and $null -eq $state.recent[-1].peer) 'Feed missing events or leaked peer detail.'
    $state = Send-Control show-peer
    Assert-Condition ($state.recent[-1].peer -like '127.0.0.1:*') 'Peer display toggle failed.'
    $state = Send-Control hide-peer
    Assert-Condition ($null -eq $state.recent[-1].peer) 'Peer display did not turn off.'
    $json = (Invoke-WebRequest "$baseUrl/api/log/json").Content
    $csv = (Invoke-WebRequest "$baseUrl/api/log/csv").Content
    Assert-Condition ((ConvertFrom-Json $json).Count -eq 2 -and @(ConvertFrom-Csv $csv).Count -eq 2) 'Exports do not reconcile.'
    Assert-Condition ($json -notmatch 'example-user|example-value' -and $csv -notmatch 'example-user|example-value') 'Login values leaked.'
    $app.Refresh()
    $memory = [math]::Round(($app.WorkingSet64 + $workerProcess.WorkingSet64) / 1MB, 1)
    Write-Output "PASS loopback, live feed, privacy toggle, JSON and CSV. App plus running worker working set $memory MiB"

    $paused = Send-Control pause
    Start-Sleep -Milliseconds 1200
    $state = Get-State
    Assert-Condition ($state.timerState -eq 'Paused' -and $state.elapsed -eq $paused.elapsed -and $state.stopVerified) 'Pause did not freeze the timer or close listeners.'
    Assert-Condition (-not @(Get-TestListener).Count) 'Listener remained after Pause.'
    $resumed = Send-Control resume @('Http')
    Assert-Condition ($resumed.timerState -eq 'Running' -and $resumed.totalAttempts -eq 1) 'Resume did not preserve totals.'
    $reset = Send-Control reset
    Assert-Condition ($reset.timerState -eq 'Idle' -and $reset.totalAttempts -eq 0 -and $reset.elapsed -eq '00:00:00' -and $reset.stopVerified) 'Reset did not stop and clear the session.'
    Assert-Condition (-not @(Get-TestListener).Count) 'Listener remained after Reset.'
    Assert-Condition ((Invoke-RestMethod "$baseUrl/api/log/json").Count -eq 2) 'Reset discarded the previous take log.'

    $null = Send-Control start @('Ssh', 'Rdp', 'Smb', 'Http', 'Ftp')
    Assert-Condition (@(Get-TestListener).Count -eq 5) 'Start did not bind all five services.'
    $panic = Send-Control panic
    Assert-Condition ($panic.stopVerified -and -not @(Get-TestListener).Count) 'Panic Stop left listeners open.'
    Write-Output 'PASS Pause, Resume, Reset, all-service Start, and Panic Stop'

    $busyPort = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 2222)
    $busyPort.Start()
    try {
        $request = @{ Uri = "$baseUrl/api/control/start"; Headers = $headers; Method = 'Post'; ContentType = 'application/json'; Body = '["Http","Ssh"]' }
        $blocked = Invoke-WebRequest @request -SkipHttpErrorCheck
        $sockets = @(Get-TestListener)
        Assert-Condition ($blocked.StatusCode -eq 409 -and $sockets.Count -eq 1 -and $sockets[0].LocalPort -eq 2222) 'Busy-port Start left a partial worker running.'
        Assert-Condition ((Get-State).timerState -eq 'Idle') 'Busy-port Start changed the timer.'
    }
    finally { $busyPort.Stop() }

    $existingLogs = @(Get-ChildItem -LiteralPath $logs -File).Name
    $null = Send-Control start @('Http')
    $newLog = Get-ChildItem -LiteralPath $logs -File | Where-Object Name -NotIn $existingLogs
    $file = [IO.File]::OpenWrite($newLog.FullName)
    try { $file.SetLength(8MB) }
    finally { $file.Dispose() }
    try { $null = Invoke-WebRequest @testLogin -TimeoutSec 2 -SkipHttpErrorCheck }
    catch [System.Net.Http.HttpRequestException] {
        Write-Verbose 'The capped log closed the connection before an HTTP reply.'
    }
    Wait-Condition {
        $current = Get-State
        $current.logDetail -like '*log limit*' -and $current.timerState -eq 'Paused' -and -not @(Get-TestListener).Count
    } 'Log cap failed to pause the take, show the reason, or close listeners.'
    $state = Get-State
    Assert-Condition ($state.totalConnections -eq 0 -and $state.totalAttempts -eq 0 -and $state.recent.Count -eq 0) 'Log failure advanced counters or feed.'
    $null = Send-Control stop
    Write-Output 'PASS partial-start cleanup and log cap failure without counting'

    $null = Send-Control start @('Http')
    $workerProcess = Get-Process -Id (Get-TestListener).OwningProcess
    $workerProcess.Kill()
    Wait-Condition {
        $current = Get-State
        $current.listenersState -eq 'Failed' -and $current.timerState -eq 'Paused'
    } 'Worker crash failed to degrade the state.'
    Assert-Condition (-not @(Get-TestListener).Count) 'Listener remained after worker crash.'
    $null = Send-Control resume @('Http')
    Invoke-TestShutdown
    Wait-Condition { -not @(Get-TestListener).Count } 'Orphaned worker left a listener.'
    Write-Output 'PASS killed worker and killed parent cleanup'

    $config = Join-Path $temp 'honeypot.json'
    foreach ($badConfig in '{"useTunnel":true}', '{"requireSandbox":true}', '{"useTunnel":"yes"}', '{') {
        Set-Content -LiteralPath $config -Value $badConfig -Encoding utf8
        Invoke-TestStartup
        $request = @{ Uri = "$baseUrl/api/control/start"; Headers = $headers; Method = 'Post'; ContentType = 'application/json'; Body = '["Http"]' }
        $blocked = Invoke-WebRequest @request -SkipHttpErrorCheck
        Assert-Condition ($blocked.StatusCode -eq 409 -and -not @(Get-TestListener).Count) 'Unsafe configuration allowed Start.'
        Invoke-TestShutdown
    }
    Write-Output 'PASS tunnel, required sandbox, and malformed config fail closed'
}
finally {
    Invoke-TestShutdown
    $resolved = (Resolve-Path -LiteralPath $temp).Path
    if ($resolved -eq $temp -and (Split-Path $resolved -Leaf).StartsWith('honeypot-smoke-')) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
