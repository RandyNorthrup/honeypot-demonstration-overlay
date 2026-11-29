# Installs the honeypot sandbox identity and firewall rules.
# Run once from an elevated PowerShell. Idempotent: safe to run again.
# This script creates a low-privilege local user for the listener worker and
# blocks that worker program from reaching the local network. It never opens
# inbound firewall ports; listeners stay behind the tunnel and localhost.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$workerUser = 'HoneypotWorker'
$workerExeName = 'Honeypot.Worker.exe'
$rulePrefix = 'HoneypotOverlay'

$existing = Get-LocalUser -Name $workerUser -ErrorAction SilentlyContinue
if (-not $existing) {
    $password = [System.Security.SecureString]::new()
    [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N') | ForEach-Object {
        foreach ($char in $_.ToCharArray()) { $password.AppendChar($char) }
    }
    New-LocalUser -Name $workerUser -Password $password `
        -Description 'Honeypot Demonstration Overlay listener worker. No interactive use.' `
        -AccountNeverExpires -PasswordNeverExpires | Out-Null
    Write-Host "Created local user $workerUser (random password, never displayed)."
} else {
    Write-Host "Local user $workerUser already exists; keeping it."
}

# The worker must never reach the LAN. Block its program outbound to private
# ranges; public tunnel traffic and loopback stay allowed by default rules.
$privateRanges = '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'
foreach ($range in $privateRanges) {
    $ruleName = "$rulePrefix-BlockWorkerLan-$($range -replace '[^0-9]', '-')"
    if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $ruleName -Direction Outbound -Action Block `
            -Program "%ProgramFiles%\HoneypotOverlay\Honeypot.Worker.exe" `
            -RemoteAddress $range -Profile Any | Out-Null
        Write-Host "Added firewall rule $ruleName"
    }
}

Write-Host 'Install step complete. Copy the published app to %ProgramFiles%\HoneypotOverlay, then run the health check in the dashboard.'
