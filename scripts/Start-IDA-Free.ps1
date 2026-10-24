# Starts this installation with its configured Python, without inherited venv overrides.
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$DatabasePath,
    [string[]]$IdaArguments = @()
)
$ErrorActionPreference = 'Stop'
$state = Join-Path $PSScriptRoot '.ida-free-idapython'
$manifest = Get-Content -LiteralPath (Join-Path $state 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$python = Join-Path (Split-Path -Parent $manifest.python_dll) 'python.exe'
$forward = @($IdaArguments)
if ($DatabasePath) { $forward += $DatabasePath }
& $python (Join-Path $state 'launch.py') @forward
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
