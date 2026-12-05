[CmdletBinding()]
param([string]$Executable)
$ErrorActionPreference = 'Stop'
if (-not $Executable) { $Executable = Join-Path $PSScriptRoot '../target/release/rspa-file.exe' }
$exe = (Resolve-Path -LiteralPath $Executable).Path
$aliasName = 'cli-test-' + [guid]::NewGuid().ToString('N')
$fullName = 'rspa-k2-' + $aliasName
$provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
$root = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) $aliasName)).FullName
$plain = Join-Path $root 'public-input'
$wire = Join-Path $root 'backup'
$slots = Join-Path $root 'slots'
$restored = Join-Path $root 'restored'
$created = $false
try {
    if ([Security.Cryptography.CngKey]::Exists($fullName, $provider)) {
        throw 'Test alias collision'
    }
    & $exe keygen-tpm $aliasName
    if ($LASTEXITCODE -ne 0) { throw 'TPM CLI provisioning failed' }
    $created = $true
    [IO.File]::WriteAllBytes($plain, [byte[]](0..255))
    & $exe encrypt-slots $plain $wire --key $slots --tpm-slot $aliasName
    if ($LASTEXITCODE -ne 0) { throw 'TPM slot encryption failed' }
    $envelope = [IO.File]::ReadAllBytes($slots)
    if ($envelope.Length -ne 431 -or $envelope[32] -ne 1 -or $envelope[33] -ne 8) {
        throw 'Unexpected single TPM-slot wire encoding'
    }
    & $exe verify-slot $wire --key $slots --slot 0 --tpm $aliasName
    if ($LASTEXITCODE -ne 0) { throw 'TPM slot verification failed' }
    & $exe decrypt-slot $wire $restored --key $slots --slot 0 --tpm ($aliasName + '-missing')
    if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath $restored)) {
        throw 'Missing hardware key did not fail closed'
    }
    $envelope[38] = $envelope[38] -bxor 1
    [IO.File]::WriteAllBytes($slots, $envelope)
    & $exe decrypt-slot $wire $restored --key $slots --slot 0 --tpm $aliasName
    if ($LASTEXITCODE -eq 0 -or (Test-Path -LiteralPath $restored)) {
        throw 'Damaged hardware capsule did not fail closed'
    }
    $envelope[38] = $envelope[38] -bxor 1
    [IO.File]::WriteAllBytes($slots, $envelope)
    & $exe decrypt-slot $wire $restored --key $slots --slot 0 --tpm $aliasName
    if ($LASTEXITCODE -ne 0 -or
        (Get-FileHash -LiteralPath $restored).Hash -ne (Get-FileHash -LiteralPath $plain).Hash) {
        throw 'TPM restore did not reproduce the input'
    }
} finally {
    if ($created) {
        $ownedKey = [Security.Cryptography.CngKey]::Open($fullName, $provider)
        try {
            if ($ownedKey.KeyName -cne $fullName) { throw 'Unexpected TPM alias' }
            $ownedKey.Delete()
        } finally {
            $ownedKey.Dispose()
        }
        if ([Security.Cryptography.CngKey]::Exists($fullName, $provider)) {
            throw 'Test alias cleanup failed'
        }
    }
    foreach ($file in $restored, $slots, $wire, $plain) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($root)
}
Write-Output 'PASS hardware CLI provisioning, 431-byte TPM slot, cross-process verify and restore, missing key and tamper rejection, test alias cleanup.'
