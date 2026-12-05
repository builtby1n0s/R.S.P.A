# Windows x64. Install into a per-user cache, shared by clean checkouts.
[CmdletBinding()]
param([string]$ToolRoot = (Join-Path $env:LOCALAPPDATA 'RSPA\toolchains'),
      [switch]$VerifyOnly, [switch]$BuildOnly)
$ErrorActionPreference = 'Stop'
$base = 'https://github.com/alire-project/GNAT-FSF-builds/releases/download'
$packages = @(
    @('gnat-15.2', "$base/gnat-15.2.0-1/gnat-x86_64-windows64-15.2.0-1.tar.gz", '346e2e00273fecc03bfa333f8e01131d05c8a87e57d4def2c61ae3018744785b'),
    @('gprbuild-25', "$base/gprbuild-25.0.0-1/gprbuild-x86_64-windows64-25.0.0-1.tar.gz", '1bcdf5e81854baaa293a0661a56b0d842c94c0d3975d7ab4a025e6939a98316a'),
    @('gnatprove-15.1', "$base/gnatprove-15.1.0-1/gnatprove-x86_64-windows64-15.1.0-1.tar.gz", 'e4a7aacd1d06449da4f1558492c77b1746d0dcf74c0909b18ba46e7fbe95a73e'),
    @('sodium-1.0.22', 'https://github.com/jedisct1/libsodium/releases/download/1.0.22-RELEASE/libsodium-1.0.22-mingw.tar.gz', '1d99e0afaf27bce664249232e9dc628ae6bb7b49f0ab53ad6db372b028a35d9d'),
    @('llvm-ucrt-20261202', 'https://github.com/mstorsjo/llvm-mingw/releases/download/20261202/llvm-mingw-20261202-ucrt-x86_64.zip', '89853ceeae5863c9e69b13576d0da910b586aff5b250a3a4c2951cd71b497158'),
    @('minisign-0.12', 'https://github.com/jedisct1/minisign/releases/download/0.12/minisign-0.12-win64.zip', '37b600344e20c19314b2e82813db2bfdcc408b77b876f7727889dbd46d539479'),
    @('provider-src-1022', 'https://github.com/jedisct1/libsodium/releases/download/1.0.22-RELEASE/libsodium-1.0.22.tar.gz', 'adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349')
)
# SHA-256 of the sorted UTF-8 entries "relative/path<NUL>uppercase SHA256<LF>"
# computed from the regular files in each verified upstream archive.
$trees = @{
    'gnat-15.2' = '773e99bf698569441b769824be9c3b677946c8641848d65555136ddc3aa70c71'
    'gprbuild-25' = 'ae5ffe91a007fd5764b6666ccee81ef0c9e7380663feeb1dbc4dfd14034ef66c'
    'gnatprove-15.1' = 'c1aa4a92ef8cd122e5030d7c3585f4e936892611a4761f59dbf43eaad0fa5a45'
    'sodium-1.0.22' = '81dd856e0cd77ed17bfda4755b3a126ffffe3920c36946a3f1b43fca152e88a0'
    'llvm-ucrt-20261202' = '02c379fa869578a6ea2902730e92c7131c3efeca4ef020681b52215c27bb3dcc'
    'minisign-0.12' = '3c211ebb4e43c55eb41ef35fadc70ae69a7ee2142fc806f9e0f8bcef9e96a64d'
    'provider-src-1022' = '15f1c9c24a7bcd54c75d2060385a8f8d108e1e93514570cb90f5bb08f88bcdd1'
}
function Get-PackageDigest([string]$dir, [string]$LegacyDigest) {
    $root = [IO.Path]::GetFullPath($dir)
    $pending = New-Object 'Collections.Generic.Stack[string]'
    $files = New-Object 'Collections.Generic.List[string]'
    $pending.Push($root)
    while ($pending.Count) {
        $folder = $pending.Pop()
        if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) {
            throw "Unexpected reparse point in $folder"
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($folder)) {
            $attributes = [IO.File]::GetAttributes($entry)
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected reparse point in $entry" }
            if ($attributes -band [IO.FileAttributes]::Directory) { $pending.Push($entry); continue }
            $rel = $entry.Substring($root.Length + 1).Replace('\', '/')
            if ($rel -ceq '.installed' -and $LegacyDigest) {
                $stamp = [IO.FileInfo]::new($entry)
                if ($stamp.Length -gt 66 -or [IO.File]::ReadAllText($entry) -cnotmatch
                    ('\A' + $LegacyDigest + '(\r?\n)?\z')) { throw "Invalid legacy stamp in $dir" }
            } else { $files.Add($rel) }
        }
    }
    $files.Sort([StringComparer]::Ordinal)
    $sha = [Security.Cryptography.SHA256]::Create()
    $manifest = New-Object Text.StringBuilder
    try {
        foreach ($rel in $files) {
            $stream = [IO.File]::OpenRead([IO.Path]::Combine($root, $rel))
            try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
            finally { $stream.Dispose() }
            $null = $manifest.Append($rel).Append([char]0).Append($hash).Append([char]10)
        }
        return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($manifest.ToString()))).Replace('-', '')
    } finally { $sha.Dispose() }
}
function Get-PinnedDownload([uri]$Uri, [string]$Destination) {
    Add-Type -AssemblyName System.Net.Http
    $handler = New-Object Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object Net.Http.HttpClient($handler)
    try {
        for ($hop = 0; $hop -lt 6; $hop++) {
            if ($Uri.Scheme -ne 'https' -or !$Uri.IsDefaultPort -or $Uri.UserInfo -or
                $Uri.Host -notin @('github.com','release-assets.githubusercontent.com','objects.githubusercontent.com')) {
                throw "Untrusted package download location"
            }
            $response = $client.GetAsync($Uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -in 301,302,303,307,308) {
                    $Uri = [uri]::new($Uri, $response.Headers.Location)
                    continue
                }
                $null = $response.EnsureSuccessStatusCode()
                $dest = [IO.File]::Create($Destination)
                try { $response.Content.CopyToAsync($dest).GetAwaiter().GetResult() | Out-Null }
                finally { $dest.Dispose() }
                return
            } finally { $response.Dispose() }
        }
        throw 'Too many package redirects'
    } finally { $client.Dispose() }
}
function Install-PinnedToolchain {
foreach ($pkg in $packages) {
    $name, $url, $digest = $pkg
    if ($BuildOnly -and $name -eq 'gnatprove-15.1') { continue }
    $archive = Join-Path $ToolRoot "$name.tar.gz"
    $dir = Join-Path $ToolRoot $name
    if (Test-Path -LiteralPath $dir) {
        if ((Get-PackageDigest $dir $digest) -ne $trees[$name]) {
            throw "Cached $name differs from the pinned package. Choose a fresh directory with -ToolRoot."
        }
        Write-Host "Verified $name"
        continue
    }
    if ($VerifyOnly) { throw "Missing pinned package $name. Run tools/setup.ps1 first." }
    if (!(Test-Path -LiteralPath $archive)) {
        # Existing installs may have the same pinned archive in the former cache.
        $legacy = Join-Path $env:TEMP "rspa-tools\$name.tar.gz"
        $part = Join-Path $work "$name.part"
        if (Test-Path -LiteralPath $legacy) { [IO.File]::Copy($legacy, $part) }
        else { Get-PinnedDownload $url $part }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $part).Hash -ne $digest) { throw "SHA-256 mismatch for $name" }
        try { [IO.File]::Move($part, $archive) }
        catch [IO.IOException] { if (!(Test-Path -LiteralPath $archive)) { throw } }
    }
    # Deny writes and renames for the full hash + extraction window.
    $guard = [IO.File]::Open($archive, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -Algorithm SHA256 -InputStream $guard).Hash -ne $digest) { throw "SHA-256 mismatch for $name" }
        if ($name -eq 'provider-src-1022') {
            & (Join-Path $ToolRoot 'minisign-0.12/x86_64/minisign.exe') -Vm $archive -x "$PSScriptRoot/libsodium-1.0.22.minisig" -P 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'
            if ($LASTEXITCODE -ne 0) { throw 'Upstream provider signature mismatch' }
        }
        $stage = Join-Path $work $name
        $null = [IO.Directory]::CreateDirectory($stage)
        $tar = Join-Path ([Environment]::SystemDirectory) 'tar.exe'
        if ($name -like 'sodium-*') { & $tar -xf $archive -C $stage }
        else { & $tar -xf $archive -C $stage --strip-components=1 }
        if ($LASTEXITCODE -ne 0) { throw "Extraction failed for $name" }
        if ((Get-PackageDigest $stage) -ne $trees[$name]) { throw "Extracted contents differ for $name" }
        try { [IO.Directory]::Move($stage, $dir) }
        catch [IO.IOException] {
            if (!(Test-Path -LiteralPath $dir) -or (Get-PackageDigest $dir $digest) -ne $trees[$name]) { throw }
        }
    } finally { $guard.Dispose() }
    Write-Host "Installed $name"
}
$providerDir = Join-Path $ToolRoot 'provider-ssp-cfg'
$providerArchive = Join-Path $providerDir 'libsodium.a'
$providerDigest = '703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98'
if (!(Test-Path -LiteralPath $providerArchive) -and !$VerifyOnly) {
    $stage = Join-Path $work 'provider-build'
    & "$PSScriptRoot/build-provider.ps1" -Source (Join-Path $ToolRoot 'provider-src-1022') -Llvm (Join-Path $ToolRoot 'llvm-ucrt-20261202') -OutputDirectory $stage
    if ((Get-FileHash -LiteralPath (Join-Path $stage 'libsodium.a')).Hash -ne $providerDigest) { throw 'Unexpected source-built provider' }
    try { [IO.Directory]::Move($stage, $providerDir) }
    catch [IO.IOException] { if (!(Test-Path -LiteralPath $providerArchive)) { throw } }
}
if (!(Test-Path -LiteralPath $providerArchive) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $providerArchive).Hash -ne $providerDigest) { throw 'Missing or invalid SSP/CFG provider' }
}

function Remove-OwnedSetupDirectory([string]$path) {
    $resolved = (Resolve-Path -LiteralPath $path).Path
    $name = [IO.Path]::GetFileName($resolved)
    if ([IO.Path]::GetDirectoryName($resolved) -ine $ToolRoot -or
        $name -cnotmatch '^\.rspa-setup-[0-9a-f]{32}$' -or
        ([IO.File]::GetAttributes($resolved) -band [IO.FileAttributes]::ReparsePoint)) { return }
    $marker = Join-Path $resolved '.rspa-owner'
    if ([IO.File]::Exists($marker) -and [IO.File]::ReadAllText($marker) -ceq $name) {
        [IO.Directory]::Delete($resolved, $true)
    }
}

if (!$VerifyOnly) { $null = [IO.Directory]::CreateDirectory($ToolRoot) }
$ToolRoot = (Resolve-Path -LiteralPath $ToolRoot -ErrorAction Stop).Path
if ([IO.File]::GetAttributes($ToolRoot) -band [IO.FileAttributes]::ReparsePoint) { throw 'Tool root is a reparse point' }
if ($VerifyOnly) { Install-PinnedToolchain; return }
# Only setup writers acquire this lock. Verified, installed packages are immutable.
$sha = [Security.Cryptography.SHA256]::Create()
try { $lockId = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($ToolRoot.ToUpperInvariant()))).Replace('-','') }
finally { $sha.Dispose() }
$mutex = [Threading.Mutex]::new($false, "Global\RSPA-setup-$lockId")
$locked = $false
try {
    try { $locked = $mutex.WaitOne() } catch [Threading.AbandonedMutexException] { $locked = $true }
    foreach ($old in [IO.Directory]::EnumerateDirectories($ToolRoot, '.rspa-setup-*')) {
        Remove-OwnedSetupDirectory $old
    }
    $work = Join-Path $ToolRoot ('.rspa-setup-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($work)
    [IO.File]::WriteAllText((Join-Path $work '.rspa-owner'), [IO.Path]::GetFileName($work))
    try { Install-PinnedToolchain } finally { Remove-OwnedSetupDirectory $work }
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
