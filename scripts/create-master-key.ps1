# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 davdxpx
#Requires -Version 7

<#
.SYNOPSIS
    One-time creation of the offline .pnk root (master) key.

.DESCRIPTION
    Builds pnk-keys, creates a root key in a temporary trust folder (pnk-keys asks for the key passphrase),
    packs the encrypted key file, root_keys.toml and a README.txt into an AES-256 7-Zip archive with
    encrypted file names (7-Zip asks for the archive password), copies the public key to a separate folder,
    and wipes the temporary files. Refuses to run when the archive already exists.

.PARAMETER OutDir
    Where the archive and the public/ folder go. Defaults to Desktop\pnk-root-key.

.PARAMETER Name
    Root key name. Defaults to peanuts-root.

.PARAMETER TestPassphraseFile
    Tests only: file whose first line is used as key passphrase and archive password, without prompts.
    Never use it for the real key.
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'pnk-root-key'),
    [string]$Name = 'peanuts-root',
    [string]$TestPassphraseFile
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-Exit([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

$repo = Split-Path -Parent $PSScriptRoot
$archive = Join-Path $OutDir "$Name-SECRET.7z"
$publicOut = Join-Path $OutDir 'public'

if (Test-Path -LiteralPath $archive) { throw "$archive already exists. This script runs once; refusing to overwrite." }
if (Test-Path -LiteralPath $publicOut) { throw "$publicOut already exists. Refusing to overwrite." }

$sevenZip = (Get-Command 7z.exe -ErrorAction SilentlyContinue)?.Source
if (-not $sevenZip) {
    foreach ($candidate in @("$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe")) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) { $sevenZip = $candidate; break }
    }
}
if (-not $sevenZip) {
    throw '7-Zip (7z.exe) not found in PATH or C:\Program Files\7-Zip. Install it from https://www.7-zip.org/ and run again. There is deliberately no fallback to weak ZIP encryption.'
}

# Only test mode may feed passphrases from a file; never inherit that from the caller's environment.
Remove-Item Env:\PNK_KEYS_PASSPHRASE_FILE, Env:\PNK_KEYS_NEW_PASSPHRASE_FILE -ErrorAction SilentlyContinue
if ($TestPassphraseFile) {
    Write-Warning 'TEST MODE: passphrase read from a file. Do not use this key for anything real.'
    $testPass = (Get-Content -LiteralPath $TestPassphraseFile -TotalCount 1)
}

$targetDir = Join-Path $repo 'target'
$exe = Join-Path $targetDir 'release\pnk-keys.exe'
if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $targetDir 'release/pnk-keys' }
if (Test-Path -LiteralPath $exe) {
    Write-Host "==> Using the built pnk-keys ($exe)"
} else {
    Write-Host '==> Building pnk-keys (release)'
    # Call cargo through rustup itself: rustup's cargo.exe is a symbolic link, which a remote (SSH) session cannot start.
    $rustup = Get-Command rustup -ErrorAction SilentlyContinue
    if ($rustup) { & $rustup.Source run stable cargo build --release --locked -p pnk-keys --manifest-path (Join-Path $repo 'Cargo.toml') --target-dir $targetDir }
    else { & cargo build --release --locked -p pnk-keys --manifest-path (Join-Path $repo 'Cargo.toml') --target-dir $targetDir }
    Assert-Exit 'cargo build'
    $exe = Join-Path $targetDir 'release\pnk-keys.exe'
    if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $targetDir 'release/pnk-keys' }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pnk-root-" + [guid]::NewGuid().ToString('N'))
$trust = Join-Path $tmp 'trust'
$bundle = Join-Path $tmp 'bundle'
try {
    New-Item -ItemType Directory -Force -Path $bundle | Out-Null
    & $exe init $trust | Out-Null
    Assert-Exit 'pnk-keys init'

    if ($TestPassphraseFile) { $env:PNK_KEYS_PASSPHRASE_FILE = (Resolve-Path -LiteralPath $TestPassphraseFile).Path }
    Write-Host "==> Creating root key '$Name' (choose a strong key passphrase, at least 12 characters)"
    $out = & $exe root new $trust --name $Name
    Assert-Exit 'pnk-keys root new'
    $out | ForEach-Object { Write-Host $_ }
    $keyId = ($out | Select-String -Pattern 'key id:\s+(\S+)').Matches[0].Groups[1].Value
    $fingerprint = ($out | Select-String -Pattern 'fingerprint:\s+(.+)$').Matches[0].Groups[1].Value.Trim()
    $created = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')

    Copy-Item -LiteralPath (Join-Path $trust "private\$Name.key") -Destination $bundle
    Copy-Item -LiteralPath (Join-Path $trust 'public\root_keys.toml') -Destination $bundle
    $readme = @"
.pnk ROOT KEY (offline master key)

Name:        $Name
Key id:      $keyId
Fingerprint: $fingerprint  (SHA-256 of the public key)
Created:     $created (UTC)

Contents
  $Name.key        Encrypted secret key (pnk-key/1, Argon2id + XChaCha20-Poly1305).
                   Unlocking it needs the KEY PASSPHRASE (not the archive password).
  root_keys.toml   The matching public key. This is what the app bundles.

How to use it (on an offline machine)
  1. pnk-keys init <trust-dir>
  2. Copy $Name.key to <trust-dir>/private/ and root_keys.toml to <trust-dir>/public/
  3. pnk-keys key new <trust-dir> --name <signer>
     pnk-keys delegate <trust-dir> --root $Name --key <signer> --role trusted_ci --days 365
     pnk-keys cert / revoke / list / verify  (see pnk-keys --help)
  4. pnk-keys export <trust-dir> --out <app assets dir>
  5. Delete <trust-dir>/private/$Name.key when done.

Rules
  - Keep this archive offline: two copies on separate media in separate places.
  - Never commit, upload or e-mail the key file or this archive.
  - The archive password and the key passphrase are two different secrets.
    Hand them over on different channels, never together with the archive.
  - If the key may be compromised: create a new root key, ship an app update whose
    root_keys.toml drops the old key id, and re-issue all delegations.
"@
    [IO.File]::WriteAllText((Join-Path $bundle 'README.txt'), $readme.Replace("`r`n", "`n"))

    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Write-Host '==> Creating the encrypted archive (7-Zip asks for the ARCHIVE password, twice)'
    $files = Get-ChildItem -LiteralPath $bundle | ForEach-Object { $_.FullName }
    if ($TestPassphraseFile) {
        & $sevenZip a -t7z -mhe=on -mx=9 "-p$testPass" $archive @files | Out-Null
    } else {
        & $sevenZip a -t7z -mhe=on -mx=9 -p $archive @files
    }
    Assert-Exit '7-Zip archive'
    Write-Host '==> Testing the archive (enter the archive password once more)'
    if ($TestPassphraseFile) { & $sevenZip t "-p$testPass" $archive | Out-Null } else { & $sevenZip t $archive }
    Assert-Exit '7-Zip archive test'
    # With encrypted headers a wrong password must not even list the archive (catches an empty password).
    & $sevenZip l "-p$([guid]::NewGuid())" $archive *> $null
    if ($LASTEXITCODE -eq 0) { throw "$archive opens without the right password; delete it and run again with a non-empty archive password." }

    New-Item -ItemType Directory -Force -Path $publicOut | Out-Null
    Copy-Item -LiteralPath (Join-Path $trust 'public\root_keys.toml') -Destination $publicOut
}
finally {
    Remove-Item Env:\PNK_KEYS_PASSPHRASE_FILE -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $tmp) {
        # Best effort: overwrite before deleting. SSDs may keep old blocks, so the key file is only ever
        # written encrypted anyway.
        Get-ChildItem -LiteralPath $tmp -Recurse -File | ForEach-Object {
            $junk = [byte[]]::new([Math]::Max($_.Length, 1))
            [Security.Cryptography.RandomNumberGenerator]::Fill($junk)
            [IO.File]::WriteAllBytes($_.FullName, $junk)
        }
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}

Write-Host ''
Write-Host 'Root key created.'
Write-Host "  Archive:     $archive"
Write-Host "  Public key:  $(Join-Path $publicOut 'root_keys.toml')"
Write-Host "  Key id:      $keyId"
Write-Host "  Fingerprint: $fingerprint"
Write-Host ''
Write-Host 'Checklist'
Write-Host '  [ ] Copy the archive to two offline media, store them in different places, delete other copies.'
Write-Host '  [ ] Hand over archive, archive password and key passphrase on three different channels.'
Write-Host '  [ ] Commit only public/root_keys.toml (into the app or pnk trust repo).'
Write-Host '  [ ] Compare the key id and fingerprint above with what the app shows after bundling.'
