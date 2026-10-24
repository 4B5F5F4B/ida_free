#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Position=0)][string]$DatabasePath, [string[]]$IdaArguments = @())
$ErrorActionPreference = 'Stop'
$state = Join-Path $PSScriptRoot '.ida-free-mcp'
$parameters = @((Join-Path $state 'launch_gui.py')) + $IdaArguments
if ($DatabasePath) { $parameters += $DatabasePath }
& (Join-Path $state 'runtime\python.exe') @parameters
exit $LASTEXITCODE
