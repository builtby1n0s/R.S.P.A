# Test existing mounted storage only. Specify a writable directory on each volume.
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$Directory,
      [string]$Executable = (Join-Path $PSScriptRoot '../target/release/rspa-file.exe'))
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Executable).Path
foreach ($parent in $Directory) {
    $base = (Get-Item -LiteralPath $parent).FullName
    $id = '.rspa-volume-test-' + [guid]::NewGuid().ToString('N')
    $work = (New-Item -Type Directory -Path (Join-Path $base $id)).FullName
    $clear = Join-Path $work 'public-input'
    $wire = Join-Path $work 'backup'
    $key = Join-Path $work 'recovery'
    $restore = Join-Path $work 'restored'
    try {
        $bytes = New-Object byte[] 65532
        for ($i=0; $i -lt $bytes.Length; $i++) { $bytes[$i] = $i % 251 }
        [IO.File]::WriteAllBytes($clear, $bytes)
        & $exe encrypt $clear $wire --key $key
        if ($LASTEXITCODE) { throw 'Volume encryption failed' }
        & $exe verify $wire --key $key
        if ($LASTEXITCODE) { throw 'Volume verification failed' }
        & $exe decrypt $wire $restore --key $key
        if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $restore).Hash -ne (Get-FileHash -LiteralPath $clear).Hash) {
            throw 'Restored bytes differ'
        }
        [IO.File]::Delete($restore)
        $stream = [IO.File]::Open($wire, 'Open', 'Write', 'None')
        try { $stream.SetLength($stream.Length - 1) } finally { $stream.Dispose() }
        & $exe decrypt $wire $restore --key $key
        if (!$LASTEXITCODE -or [IO.File]::Exists($restore)) { throw 'Truncation publication failed' }
        Write-Output "PASS $([IO.Path]::GetPathRoot($work)) two-frame restore, byte equality and truncation cleanup"
    } finally {
        foreach ($file in $restore,$key,$wire,$clear) { [IO.File]::Delete($file) }
        [IO.Directory]::Delete($work)
    }
}
exit 0
