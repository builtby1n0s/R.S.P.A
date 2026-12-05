function Get-VerificationInputs([string]$root) {
    $files = @('Cargo.toml','Cargo.lock','rust-toolchain.toml','build.rs','docs/spec-v2.md',
               '.github/workflows/reproducible-release.yml','docs/provider-delta.tsv','LICENSE','NOTICE','THIRD_PARTY_NOTICES.md',
               'docs/test-vectors-v2.md','docs/epoch-stream.md','docs/formal-assurance.md',
               'docs/windows-hardening.md','docs/cli-workflows.md','docs/bindings.md') + @(
        foreach ($dir in 'src','native','benches','tests','tools','proofs','include','bindings','fuzz','licenses') {
            if (![IO.Directory]::Exists((Join-Path $root $dir))) { continue }
            $folders = [Collections.Generic.Stack[string]]::new()
            $folders.Push((Join-Path $root $dir))
            while ($folders.Count) {
                $folder = $folders.Pop()
                foreach ($sub in [IO.Directory]::EnumerateDirectories($folder)) {
                    if ([IO.Path]::GetFileName($sub) -in 'target','__pycache__') { continue }
                    if ([IO.File]::GetAttributes($sub) -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected source directory link: $sub" }
                    $folders.Push($sub)
                }
                foreach ($file in [IO.Directory]::EnumerateFiles($folder)) {
                    if ([IO.Path]::GetExtension($file) -notin '.pyc','.pyo') { $file.Substring($root.Length + 1) }
                }
            }
        }
        Get-ChildItem -File -LiteralPath (Join-Path $root 'ada') | ForEach-Object { "ada\$($_.Name)" }
    )
    $map = [ordered]@{}
    foreach ($name in ($files | Sort-Object)) {
        $map[$name.Replace('\','/')] = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $name)).Hash
    }
    return $map
}

function Write-VerificationProvenance($session, $report, $inputs, $gpr, $prove, $executable) {
    $root = (Get-Location).Path
    $after = Get-VerificationInputs $root
    if (($after | ConvertTo-Json -Compress) -cne ($inputs | ConvertTo-Json -Compress)) {
        throw 'Verification inputs changed during this run. Repeat verification.'
    }
    $gitHead = $null
    $dirty = $null
    if ((Test-Path -LiteralPath '.git') -and (Get-Command git -ErrorAction SilentlyContinue)) {
        $gitHead = git rev-parse HEAD
        $dirty = [bool](git status --porcelain)
    }
    $toolHashes = [ordered]@{}
    foreach ($exe in $gpr, $prove, $env:RUSTC, $env:RSPA_CARGO, $env:RSPA_CC, (Join-Path $env:RSPA_TOOLS 'llvm-ucrt-20261202/bin/ld.lld.exe'), (Join-Path $env:RSPA_TOOLS 'gnat-15.2\bin\gcc.exe')) {
        $toolHashes[[IO.Path]::GetFileName($exe)] = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash
    }
    $gates = [ordered]@{}
    foreach ($rel in 'pe.txt','cryptoverif/indcca.log','cryptoverif/intctxt.log','cryptoverif/cmt4.log','mutations/results.txt') {
        if (Test-Path -LiteralPath (Join-Path $session $rel)) {
            $gates[$rel] = (Get-FileHash -LiteralPath (Join-Path $session $rel)).Hash
        }
    }
    $receipt = [ordered]@{
        utc = [datetime]::UtcNow.ToString('o')
        gitHead = $gitHead
        dirty = $dirty
        rustc = @(& $env:RUSTC -vV)
        toolSha256 = $toolHashes
        sourceSha256 = $inputs
        gateOutputSha256 = $gates
        providerArchiveSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $env:RSPA_VERIFIED_SODIUM).Hash
        reportSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $report).Hash
        executableSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $executable).Hash
        verificationCommand = if ($gates.Contains('mutations/results.txt')) { 'tools/verify.ps1 -ProofMutations' } else { 'tools/verify.ps1' }
    }
    $out = Join-Path $session 'verification.json'
    [IO.File]::WriteAllText($out, ($receipt | ConvertTo-Json -Depth 5))
    Write-Host "Verification receipt: $out"
}
