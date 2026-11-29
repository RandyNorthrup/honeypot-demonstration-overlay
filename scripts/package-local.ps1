[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$artifact = Join-Path $root 'artifacts/HoneypotOverlay-0.1.1-local-preview-win-x64.zip'
$staging = Join-Path ([IO.Path]::GetTempPath()) ("honeypot-package-" + [guid]::NewGuid().ToString('N'))
$app = Join-Path $staging 'app'
$worker = Join-Path $staging 'worker'
if (Test-Path -LiteralPath $artifact) {
    throw "Artifact already exists at $artifact. Move it before rebuilding."
}

Push-Location $root
try {
    dotnet publish src/Honeypot.App/Honeypot.App.csproj -c Release -r win-x64 --self-contained true -o $app
    if ($LASTEXITCODE -ne 0) { throw 'App publish failed.' }
    dotnet publish src/Honeypot.Worker/Honeypot.Worker.csproj -c Release -r win-x64 --self-contained true -o $worker
    if ($LASTEXITCODE -ne 0) { throw 'Worker publish failed.' }

    foreach ($file in 'Honeypot.Worker.exe', 'Honeypot.Worker.dll', 'Honeypot.Worker.deps.json', 'Honeypot.Worker.runtimeconfig.json') {
        Copy-Item -LiteralPath (Join-Path $worker $file) -Destination $app
    }
    Copy-Item -LiteralPath 'README.md' -Destination $app
    New-Item -ItemType Directory -Path (Split-Path $artifact) -Force | Out-Null
    [IO.Compression.ZipFile]::CreateFromDirectory($app, $artifact)
    Get-FileHash -LiteralPath $artifact -Algorithm SHA256 | Format-List
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $staging) {
        $resolved = (Resolve-Path -LiteralPath $staging).Path
        if ($resolved -eq $staging -and (Split-Path $resolved -Leaf).StartsWith('honeypot-package-')) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
