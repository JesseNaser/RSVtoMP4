param(
    [string]$Compiler = ""
)

$ErrorActionPreference = "Stop"

$expectedKitSize = [UInt64]95544880
$expectedKitHash = "bb6e7dc54794e2aaddad35854354e6f35de319580fd18cb092060f2c81c6a364"
$expectedLicenseSize = [UInt64]31180
$expectedLicenseHash = "217ffd35c581c5c8889dc642e1a67603f6b830b17a7f331df1a8c2bf2b914dba"
$trailerSize = 64
$trailerVersion = [UInt32]1

$projectRoot = Split-Path -Parent $PSScriptRoot
$source = Join-Path $PSScriptRoot "RSVtoMP4.c"
$kit = Join-Path $PSScriptRoot "rsv-kit.exe"
$license = Join-Path $PSScriptRoot "license.zip"
$runDirectory = Join-Path $projectRoot "run"
$output = Join-Path $runDirectory "RSVtoMP4.exe"

if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "C source file not found: $source"
}
if (-not (Test-Path -LiteralPath $kit -PathType Leaf)) {
    throw "Bundled toolkit not found: $kit`nMove the pinned rsv-kit.exe into the code directory before building."
}
if (-not (Test-Path -LiteralPath $license -PathType Leaf)) {
    throw "Bundled license archive not found: $license`nMove license.zip into the code directory before building."
}

$kitItem = Get-Item -LiteralPath $kit
if ([UInt64]$kitItem.Length -ne $expectedKitSize) {
    throw "rsv-kit.exe has the wrong size. Expected $expectedKitSize bytes, found $($kitItem.Length)."
}
$kitHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $kit).Hash.ToLowerInvariant()
if ($kitHash -cne $expectedKitHash) {
    throw "rsv-kit.exe failed SHA-256 validation.`nExpected: $expectedKitHash`nActual:   $kitHash"
}

$licenseItem = Get-Item -LiteralPath $license
if ([UInt64]$licenseItem.Length -ne $expectedLicenseSize) {
    throw "license.zip has the wrong size. Expected $expectedLicenseSize bytes, found $($licenseItem.Length)."
}
$licenseHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $license).Hash.ToLowerInvariant()
if ($licenseHash -cne $expectedLicenseHash) {
    throw "license.zip failed SHA-256 validation.`nExpected: $expectedLicenseHash`nActual:   $licenseHash"
}

if (-not $Compiler) {
    foreach ($candidate in @("cl.exe", "gcc.exe", "clang.exe", "tcc.exe")) {
        $found = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($found) {
            $Compiler = $found.Source
            break
        }
    }
}

if (-not $Compiler) {
    throw "No C compiler was found. Run from a Visual Studio Developer PowerShell, or pass -Compiler with a path to cl.exe, gcc.exe, clang.exe, or tcc.exe."
}

if (-not (Test-Path -LiteralPath $runDirectory -PathType Container)) {
    New-Item -ItemType Directory -Path $runDirectory | Out-Null
}

$buildId = [Guid]::NewGuid().ToString("N")
$stageDirectory = Join-Path ([IO.Path]::GetTempPath()) "RSVtoMP4-build-$buildId"
$launcher = Join-Path $stageDirectory "RSVtoMP4-launcher.exe"
$pendingOutput = Join-Path $runDirectory "RSVtoMP4.exe.$buildId.new"
$backupOutput = Join-Path $runDirectory "RSVtoMP4.exe.$buildId.old"
$compilerName = [IO.Path]::GetFileName($Compiler).ToLowerInvariant()

New-Item -ItemType Directory -Path $stageDirectory | Out-Null

try {
    Push-Location $stageDirectory
    try {
        switch ($compilerName) {
            "cl.exe" {
                & $Compiler /nologo /TC /W4 /O2 "/Fe:$launcher" $source
            }
            "gcc.exe" {
                & $Compiler -std=c11 -Wall -Wextra -Werror -O2 -o $launcher $source
            }
            "clang.exe" {
                & $Compiler -std=c11 -Wall -Wextra -Werror -O2 -o $launcher $source
            }
            "tcc.exe" {
                & $Compiler -Wall -Werror -O2 -o $launcher $source
            }
            default {
                throw "Unsupported compiler '$compilerName'. Use cl.exe, gcc.exe, clang.exe, or tcc.exe."
            }
        }
        $compilerExitCode = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }

    if ($compilerExitCode -ne 0) {
        throw "Compilation failed with exit code $compilerExitCode."
    }
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
        throw "The compiler reported success but did not create the staging launcher."
    }

    $launcherItem = Get-Item -LiteralPath $launcher
    if ($launcherItem.Length -lt 2) {
        throw "The staging launcher is empty or truncated."
    }
    $launcherCheck = [IO.File]::OpenRead($launcher)
    try {
        if ($launcherCheck.ReadByte() -ne 0x4d -or $launcherCheck.ReadByte() -ne 0x5a) {
            throw "The staging launcher is not a Windows PE executable."
        }
    }
    finally {
        $launcherCheck.Dispose()
    }

    # Single-file layout: launcher + license.zip + rsv-kit.exe + trailer.
    # Trailer layout (64 bytes): magic[16], LE32 version, LE32 trailer size,
    # LE64 rsv-kit payload size, and the raw 32-byte rsv-kit SHA-256 digest.
    $trailer = New-Object byte[] $trailerSize
    $magic = [Text.Encoding]::ASCII.GetBytes("RSVTOMP4KIT0001")
    if ($magic.Length -ne 15) {
        throw "Internal error: embedded toolkit magic has the wrong length."
    }
    [Array]::Copy($magic, 0, $trailer, 0, $magic.Length)

    $versionBytes = [BitConverter]::GetBytes($trailerVersion)
    $trailerSizeBytes = [BitConverter]::GetBytes([UInt32]$trailerSize)
    $payloadSizeBytes = [BitConverter]::GetBytes($expectedKitSize)
    if (-not [BitConverter]::IsLittleEndian) {
        [Array]::Reverse($versionBytes)
        [Array]::Reverse($trailerSizeBytes)
        [Array]::Reverse($payloadSizeBytes)
    }
    [Array]::Copy($versionBytes, 0, $trailer, 16, 4)
    [Array]::Copy($trailerSizeBytes, 0, $trailer, 20, 4)
    [Array]::Copy($payloadSizeBytes, 0, $trailer, 24, 8)

    $hashBytes = New-Object byte[] 32
    for ($i = 0; $i -lt $hashBytes.Length; ++$i) {
        $hashBytes[$i] = [Convert]::ToByte($expectedKitHash.Substring($i * 2, 2), 16)
    }
    [Array]::Copy($hashBytes, 0, $trailer, 32, $hashBytes.Length)

    # Always create a fresh pending file. Appending directly to an old build could
    # stack multiple overlays and make the EOF trailer point at the wrong payload.
    $pendingStream = [IO.File]::Open(
        $pendingOutput,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write,
        [IO.FileShare]::None
    )
    try {
        $launcherStream = [IO.File]::OpenRead($launcher)
        try {
            $launcherStream.CopyTo($pendingStream)
        }
        finally {
            $launcherStream.Dispose()
        }

        $licenseStream = [IO.File]::OpenRead($license)
        try {
            $licenseStream.CopyTo($pendingStream)
        }
        finally {
            $licenseStream.Dispose()
        }

        $kitStream = [IO.File]::OpenRead($kit)
        try {
            $kitStream.CopyTo($pendingStream)
        }
        finally {
            $kitStream.Dispose()
        }

        $pendingStream.Write($trailer, 0, $trailer.Length)
        $pendingStream.Flush($true)
    }
    finally {
        $pendingStream.Dispose()
    }

    $pendingItem = Get-Item -LiteralPath $pendingOutput
    $expectedOutputSize = [Int64]$launcherItem.Length + [Int64]$expectedLicenseSize + [Int64]$expectedKitSize + [Int64]$trailerSize
    if ($pendingItem.Length -ne $expectedOutputSize) {
        throw "Bundled executable has the wrong size. Expected $expectedOutputSize bytes, found $($pendingItem.Length)."
    }

    # Re-read the completed file so a short write or malformed tail can never be
    # promoted to run\RSVtoMP4.exe.
    $actualTrailer = New-Object byte[] $trailerSize
    $verifyStream = [IO.File]::OpenRead($pendingOutput)
    try {
        if ($verifyStream.Seek($launcherItem.Length, [IO.SeekOrigin]::Begin) -ne $launcherItem.Length) {
            throw "Could not locate the embedded license.zip payload."
        }
        $embeddedLicense = New-Object byte[] ([int]$expectedLicenseSize)
        $licenseRead = 0
        while ($licenseRead -lt $embeddedLicense.Length) {
            $count = $verifyStream.Read($embeddedLicense, $licenseRead, $embeddedLicense.Length - $licenseRead)
            if ($count -eq 0) {
                throw "The embedded license.zip payload is truncated."
            }
            $licenseRead += $count
        }
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            $embeddedLicenseHash = ([BitConverter]::ToString($sha256.ComputeHash($embeddedLicense))).Replace("-", "").ToLowerInvariant()
        }
        finally {
            $sha256.Dispose()
        }
        if ($embeddedLicenseHash -cne $expectedLicenseHash) {
            throw "The embedded license.zip payload failed post-write SHA-256 validation."
        }

        if ($verifyStream.Seek(-$trailerSize, [IO.SeekOrigin]::End) -ne ($expectedOutputSize - $trailerSize)) {
            throw "Could not locate the embedded toolkit trailer."
        }
        $read = 0
        while ($read -lt $actualTrailer.Length) {
            $count = $verifyStream.Read($actualTrailer, $read, $actualTrailer.Length - $read)
            if ($count -eq 0) {
                throw "The embedded toolkit trailer is truncated."
            }
            $read += $count
        }
    }
    finally {
        $verifyStream.Dispose()
    }
    if ([Convert]::ToBase64String($actualTrailer) -cne [Convert]::ToBase64String($trailer)) {
        throw "The embedded toolkit trailer failed post-write validation."
    }

    # File.Replace and same-directory File.Move are atomic filesystem operations.
    # The previous working executable remains intact if any earlier step fails.
    if (Test-Path -LiteralPath $output -PathType Leaf) {
        # Windows PowerShell's .NET runtime requires a non-null backup path.
        # Keeping it on the same volume preserves File.Replace's atomicity.
        [IO.File]::Replace($pendingOutput, $output, $backupOutput)
        Remove-Item -LiteralPath $backupOutput -Force
    }
    else {
        [IO.File]::Move($pendingOutput, $output)
    }

    $built = Get-Item -LiteralPath $output
    $hash = Get-FileHash -Algorithm SHA256 -LiteralPath $output
    Write-Host "Built single-file $($built.FullName) ($($built.Length) bytes)"
    Write-Host "Embedded license.zip: $expectedLicenseSize bytes, SHA256 $expectedLicenseHash"
    Write-Host "Embedded rsv-kit.exe: $expectedKitSize bytes, SHA256 $expectedKitHash"
    Write-Host "SHA256 $($hash.Hash.ToLowerInvariant())"
}
finally {
    if (Test-Path -LiteralPath $pendingOutput -PathType Leaf) {
        Remove-Item -LiteralPath $pendingOutput -Force
    }
    if (Test-Path -LiteralPath $backupOutput -PathType Leaf) {
        Remove-Item -LiteralPath $backupOutput -Force
    }
    if (Test-Path -LiteralPath $stageDirectory -PathType Container) {
        Remove-Item -LiteralPath $stageDirectory -Recurse -Force
    }
}
