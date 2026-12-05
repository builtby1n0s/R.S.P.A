# Compile the pinned upstream release using its Windows x64 build.zig configuration.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Llvm,
      [Parameter(Mandatory)][string]$OutputDirectory, [switch]$RecordDependencies)
$ErrorActionPreference = 'Stop'
$Source = (Resolve-Path -LiteralPath $Source).Path
$Llvm = (Resolve-Path -LiteralPath $Llvm).Path
$null = New-Item -Type Directory -Force -Path $OutputDirectory
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$src = Join-Path $Source 'src/libsodium'
$include = Join-Path $src 'include'
$cc = Join-Path $Llvm 'bin/x86_64-w64-mingw32-clang.exe'
$ar = Join-Path $Llvm 'bin/llvm-ar.exe'
$work = Join-Path $OutputDirectory ('provider-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Type Directory -Path $work
$generated = Join-Path $work 'sodium'
$null = New-Item -Type Directory -Path $generated
Copy-Item -LiteralPath (Join-Path $Source 'builds/msvc/version.h') -Destination $generated
$flags = @('-std=gnu11','-O2','-DTLS=_Thread_local','-Werror','-mguard=cf','-fstack-protector-strong','-ffunction-sections',
           '-fdata-sections','-fno-strict-aliasing','-fwrapv','-flax-vector-conversions','-Werror=vla',
           "-ffile-prefix-map=$Source=libsodium", "-I$include", "-I$include/sodium", "-I$work", "-I$generated")
$flags += @('_GNU_SOURCE','CONFIGURED','DEV_MODE','HAVE_ATOMIC_OPS','HAVE_C11_MEMORY_FENCES',
            'HAVE_CET_H','HAVE_GCC_MEMORY_FENCES','HAVE_INLINE_ASM','HAVE_INTTYPES_H',
            'HAVE_STDINT_H','HAVE_TI_MODE','NATIVE_LITTLE_ENDIAN','HAVE_RAISE','HAVE_SYS_PARAM_H',
            'SODIUM_STATIC','HAVE_CPUID','HAVE_MMINTRIN_H','HAVE_EMMINTRIN_H','HAVE_PMMINTRIN_H',
            'HAVE_TMMINTRIN_H','HAVE_SMMINTRIN_H','HAVE_AVXINTRIN_H','HAVE_AVX2INTRIN_H',
            'HAVE_AVX512FINTRIN_H','HAVE_WMMINTRIN_H','HAVE_RDRAND') | ForEach-Object { "-D$_=1" }
$sources = [string[]]([IO.Directory]::EnumerateFiles($src, '*.c', 'AllDirectories'))
[Array]::Sort($sources, [StringComparer]::Ordinal)
Push-Location -LiteralPath $work
try {
    $dependencies = [ordered]@{}
    $objects = for ($i = 0; $i -lt $sources.Length; $i++) {
        $object = '{0:d3}-{1}.o' -f $i, [IO.Path]::GetFileNameWithoutExtension($sources[$i])
        $depFlags = @()
        if ($RecordDependencies) { $depFlags = @('-MMD','-MF',"$object.d") }
        & $cc @flags @depFlags -c $sources[$i] -o $object
        if ($LASTEXITCODE -ne 0) { throw "Provider compile failed for $($sources[$i])" }
        if ($RecordDependencies) {
            $rule = ([IO.File]::ReadAllText((Join-Path $work "$object.d")) -replace '\\\r?\n',' ').Substring($object.Length + 1).Trim()
            $paths = foreach ($word in ($rule -split '(?<!\\)\s+' | Where-Object { $_ })) {
                $full = [IO.Path]::GetFullPath($word.Replace('\ ', ' '))
                if ($full.StartsWith($Source + '\',[StringComparison]::OrdinalIgnoreCase)) {
                    $full.Substring($Source.Length + 1).Replace('\','/')
                } elseif ($full -ieq (Join-Path $generated 'version.h')) { 'builds/msvc/version.h' }
                else { throw "Unexpected provider dependency: $full" }
            }
            $dependencies[$object] = @($paths | Sort-Object -Unique)
        }
        $object
    }
    [IO.File]::WriteAllLines((Join-Path $work 'objects.rsp'), [string[]]$objects)
    & $ar rcD libsodium.a '@objects.rsp'
    if ($LASTEXITCODE -ne 0) { throw 'Provider archive failed' }
    [IO.File]::Copy((Join-Path $work 'libsodium.a'), (Join-Path $OutputDirectory 'libsodium.a'), $true)
    if ($RecordDependencies) {
        [IO.File]::WriteAllText((Join-Path $OutputDirectory 'dependencies.json'), ($dependencies | ConvertTo-Json -Depth 3))
    }
    Write-Output "Compiled $($objects.Count) upstream C sources with SSP and CFG."
} finally {
    Pop-Location
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ([IO.Path]::GetDirectoryName($resolved) -eq $OutputDirectory -and
        [IO.Path]::GetFileName($resolved) -match '^provider-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
