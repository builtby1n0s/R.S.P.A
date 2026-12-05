# Windows PowerShell integration test for interrupted installs and cleanup ownership.
[CmdletBinding()]
param([string]$InterruptedChild)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Split-Path $PSScriptRoot)).Path
$setup = Join-Path $repo 'tools/setup.ps1'
if ($InterruptedChild) {
    $line = (Select-String -LiteralPath $setup -SimpleMatch 'foreach ($pkg in $packages)').LineNumber
    $null = Set-PSBreakpoint -Script $setup -Line $line -Action {
        [IO.File]::WriteAllText((Join-Path $InterruptedChild 'paused'), 'ready')
        Start-Sleep -Seconds 120
    }
    & $setup -ToolRoot $InterruptedChild -BuildOnly
    return
}
$testParent = [IO.Directory]::CreateDirectory((Join-Path $repo 'target')).FullName
$cache = Join-Path $testParent ('setup-test-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($cache)
try {
    # An existing invalid download makes the second attempt fail early and offline.
    [IO.File]::WriteAllText((Join-Path $cache 'gnat-15.2.tar.gz'), 'invalid test archive')
    $unowned = Join-Path $cache ('.rspa-setup-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($unowned)
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'
    $child = Start-Process $powershell -WindowStyle Hidden -PassThru -ArgumentList @(
        '-NoProfile','-NonInteractive','-File',('"' + $PSCommandPath + '"'),'-InterruptedChild',('"' + $cache + '"'))
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (!([IO.File]::Exists((Join-Path $cache 'paused')))) {
            if ($child.HasExited -or $timer.Elapsed.TotalSeconds -gt 20) { throw 'Setup did not reach its staged transaction' }
            Start-Sleep -Milliseconds 50
        }
        $stale = @([IO.Directory]::EnumerateDirectories($cache, '.rspa-setup-*') | Where-Object { $_ -ne $unowned })
        if ($stale.Count -ne 1) { throw 'Expected an active setup transaction' }
    } finally {
        if (!$child.HasExited) { $child.Kill() }
        $child.WaitForExit()
        $child.Dispose()
    }
    try { & $setup -ToolRoot $cache -BuildOnly; throw 'Expected invalid archive rejection' }
    catch { if ($_.Exception.Message -notmatch 'SHA-256 mismatch for gnat-15.2') { throw } }
    if ([IO.Directory]::Exists($stale[0]) -or ![IO.Directory]::Exists($unowned) -or
        @([IO.Directory]::EnumerateDirectories($cache, '.rspa-setup-*')).Count -ne 1) {
        throw 'Recovery did not preserve staging ownership'
    }
    Write-Output 'Interrupted setup recovered, failed retry cleaned, unowned directory preserved.'
} finally {
    $resolved = (Resolve-Path -LiteralPath $cache).Path
    if ([IO.Path]::GetDirectoryName($resolved) -eq $testParent -and [IO.Path]::GetFileName($resolved) -cmatch '^setup-test-[0-9a-f]{32}$') {
        [IO.Directory]::Delete($resolved, $true)
    }
}
