# Removes the honeypot sandbox identity and firewall rules.
# Run once from an elevated PowerShell. Idempotent: safe to run again.
# Session logs under the operator profile are left alone; delete them by hand
# if you want them gone. This script never deletes operator documents.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$workerUser = 'HoneypotWorker'
$rulePrefix = 'HoneypotOverlay'

Get-NetFirewallRule -DisplayName "$rulePrefix-*" -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
Write-Host 'Removed HoneypotOverlay firewall rules (if any).'

if (Get-LocalUser -Name $workerUser -ErrorAction SilentlyContinue) {
    Remove-LocalUser -Name $workerUser
    Write-Host "Removed local user $workerUser."
} else {
    Write-Host "Local user $workerUser not present."
}

Write-Host 'Uninstall step complete. Remove %ProgramFiles%\HoneypotOverlay by hand if present.'
