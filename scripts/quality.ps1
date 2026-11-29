$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)

Write-Output '== format =='
dotnet format HoneypotOverlay.slnx --verify-no-changes
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output '== build (Release, warnings as errors) =='
dotnet build HoneypotOverlay.slnx -c Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output '== test (Release) =='
dotnet test HoneypotOverlay.slnx -c Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output '== package audit =='
dotnet list HoneypotOverlay.slnx package --vulnerable --include-transitive
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output 'QUALITY PASSED'
