#requires -Version 5.1
<##
Run in Windows PowerShell 5.1 or PowerShell 7, x64. No preinstalled Python needed.
Install includes IDAPython, Ghidra and headless IDA MCP by default.
Requires Git and MSVC C++/Windows SDK, or matching -GhidraArtifact and -NativeDir builds.
Use -SkipGhidra -SkipMCP together to install only IDAPython.
Examples:
  .\Install-IDAPython.ps1 -IdaDir 'C:\Program Files\IDA Free 9.4'
  .\Install-IDAPython.ps1 -Action Smoke -IdaDir 'C:\Program Files\IDA Free 9.4'
##>
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Verify', 'Uninstall', 'Smoke', 'Download', 'GhidraInstall', 'GhidraVerify', 'GhidraUninstall', 'GhidraDownload', 'MCPInstall', 'MCPVerify', 'MCPUninstall', 'MCPSmoke', 'MCPDownload', 'HeadlessInstall', 'HeadlessVerify', 'HeadlessUninstall', 'HeadlessSmoke', 'HeadlessDownload')]
    [string]$Action = 'Install',
    [string]$IdaDir,
    [string]$CacheDir = (Join-Path $env:LOCALAPPDATA 'ida-free-idapython\cache'),
    [string]$PythonDll,
    [string]$NativeDir,
    [switch]$SkipGhidra,
    [switch]$SkipMCP,
    [string]$GhidraArtifact,
    [string]$GhidraSource,
    [string]$SdkDir,
    [ValidateRange(1, 64)][int]$BuildJobs = 6,
    [switch]$Offline,
    [ValidateRange(10, 600)][int]$Timeout = 90
)
$ErrorActionPreference = 'Stop'
try {
    if (-not [Environment]::Is64BitProcess -or $env:OS -ne 'Windows_NT') {
        throw 'Use 64-bit Windows PowerShell / PowerShell on Windows x64.'
    }
    if ($SkipGhidra -and $Action -notin @('Install', 'Download')) {
        throw '-SkipGhidra is only valid with Install or Download.'
    }
    if ($SkipMCP -and $Action -notin @('Install', 'Download')) {
        throw '-SkipMCP is only valid with Install or Download.'
    }
    if ($SkipMCP -and $NativeDir) { throw '-SkipMCP cannot be combined with -NativeDir.' }
    if ($NativeDir -and $Action -notin @('Install', 'HeadlessInstall')) {
        throw '-NativeDir is only valid with Install or HeadlessInstall.'
    }
    if ($SkipGhidra -and $GhidraArtifact) { throw '-SkipGhidra cannot be combined with -GhidraArtifact.' }
    if ($GhidraArtifact -and $Action -notin @('Install', 'GhidraInstall')) {
        throw '-GhidraArtifact is only valid with Install or GhidraInstall.'
    }
    if (-not $IdaDir -and $Action -notin @('Download', 'GhidraDownload', 'MCPDownload', 'HeadlessDownload')) {
        $candidates = @((Split-Path -Parent $PSScriptRoot), (Join-Path $env:ProgramFiles 'IDA Free 9.4')) |
            Where-Object { Test-Path -LiteralPath (Join-Path $_ 'ida.exe') } | Select-Object -Unique
        if (@($candidates).Count -ne 1) { throw 'Specify -IdaDir with the full IDA Free 9.4 installation path.' }
        $IdaDir = @($candidates)[0]
    }
    if ($Action -notin @('Download', 'GhidraDownload', 'MCPDownload', 'HeadlessDownload') -and -not (Test-Path -LiteralPath (Join-Path $IdaDir 'ida.exe'))) {
        throw "ida.exe was not found in $IdaDir"
    }
    $CacheDir = [IO.Path]::GetFullPath($CacheDir)
    [IO.Directory]::CreateDirectory($CacheDir) | Out-Null
    $assets = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'assets.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $asset = $assets.python
    $archive = Join-Path $CacheDir $asset.filename
    if (-not (Test-Path -LiteralPath $archive) -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $asset.sha256) {
        if ($Offline) { throw "Offline Python bootstrap archive missing or corrupt: $archive" }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $temporary = "$archive.$PID.part"
        try {
            Write-Host "Downloading Python bootstrap: $($asset.url)"
            Invoke-WebRequest -Uri $asset.url -OutFile $temporary -UseBasicParsing -TimeoutSec 120
            if ((Get-Item -LiteralPath $temporary).Length -gt $asset.max_bytes -or (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -ine $asset.sha256) {
                throw 'Python bootstrap SHA-256 verification failed.'
            }
            Move-Item -LiteralPath $temporary -Destination $archive -Force
        } finally {
            if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
        }
    }
    # Fresh extraction each invocation: a cached executable is never trusted without verification.
    # The bootstrap path must not contain shell-sensitive user-controlled command strings.
    $bootstrap = Join-Path $CacheDir ('bootstrap-' + [Guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($bootstrap) | Out-Null
    try {
        Expand-Archive -LiteralPath $archive -DestinationPath $bootstrap
        $parameters = @((Join-Path $PSScriptRoot 'installer.py'), $Action.ToLowerInvariant(), '--cache-dir', $CacheDir)
        if ($IdaDir) { $parameters += @('--ida-dir', [IO.Path]::GetFullPath($IdaDir)) }
        if ($PythonDll) { $parameters += @('--python-dll', [IO.Path]::GetFullPath($PythonDll)) }
        if ($NativeDir) { $parameters += @('--native-dir', [IO.Path]::GetFullPath($NativeDir)) }
        if ($SkipGhidra) { $parameters += '--skip-ghidra' }
        if ($SkipMCP) { $parameters += '--skip-mcp' }
        if ($GhidraArtifact) { $parameters += @('--ghidra-artifact', [IO.Path]::GetFullPath($GhidraArtifact)) }
        if ($GhidraSource) { $parameters += @('--ghidra-source', [IO.Path]::GetFullPath($GhidraSource)) }
        if ($SdkDir) { $parameters += @('--sdk-dir', [IO.Path]::GetFullPath($SdkDir)) }
        $parameters += @('--build-jobs', "$BuildJobs")
        if ($Offline) { $parameters += '--offline' }
        if ($Action -in @('Smoke', 'MCPSmoke', 'HeadlessSmoke')) { $parameters += @('--timeout', "$Timeout") }
        & (Join-Path $bootstrap 'python.exe') @parameters
        $result = $LASTEXITCODE
    } finally {
        # Verified absolute boundary before recursive cleanup; never delete the cache itself.
        $resolved = [IO.Path]::GetFullPath($bootstrap)
        $boundary = $CacheDir.TrimEnd('\') + '\'
        if (-not $resolved.StartsWith($boundary, [StringComparison]::OrdinalIgnoreCase) -or
            -not ([IO.Path]::GetFileName($resolved) -match '^bootstrap-[a-f0-9]{32}$')) {
            throw 'Refusing cleanup outside the bootstrap directory.'
        }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
    exit $result
} catch {
    Write-Error $_
    exit 1
}
