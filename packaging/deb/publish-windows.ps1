<#
.SYNOPSIS
    Publishes the MistARCs Debian package to the APT repository, started from Windows.

.DESCRIPTION
    Runs the Linux steps in WSL as root, where the APT signing key lives:
      1. with -Build: packaging/deb/build-deb.sh (builds HEAD from a fresh clone)
      2. packaging/deb/publish.sh: puts the newest package into the APT checkout
         and signs it; gpg asks for the key's passphrase in this window, or
         with -CredentialTarget it comes from the Windows Credential Manager
      3. commits the APT checkout and pushes it (GitHub Pages serves it about a
         minute later)
    Nothing is committed or pushed when signing fails.

.PARAMETER AptCheckout
    The checkout of MistARCs/apt (default: a folder "apt" next to this repository).

.PARAMETER Build
    Build the package first (else the newest one in /root/mistarcs-deb is used).

.PARAMETER NoPush
    Commit, but do not push.

.PARAMETER CredentialTarget
    Take the signing key's passphrase from this entry of the Windows Credential
    Manager (its password) instead of asking. Needs the PowerShell module
    CredentialManager (Install-Module CredentialManager -Scope CurrentUser).
    The passphrase reaches gpg through stdin, not the command line. Any program
    running under your Windows account can read such an entry.

.PARAMETER DryRun
    Only show what would be done: package, paths, commands. Signs nothing.

.PARAMETER Distro
    The WSL distribution (default: the default one).

.EXAMPLE
    .\packaging\deb\publish-windows.ps1 -Build

.EXAMPLE
    .\packaging\deb\publish-windows.ps1 -Build -CredentialTarget Mistarcs
#>
[CmdletBinding()]
param(
    [string]$AptCheckout,
    [switch]$Build,
    [switch]$NoPush,
    [switch]$DryRun,
    [string]$CredentialTarget,
    [string]$Distro
)
$ErrorActionPreference = 'Stop'

$wslBase = @('-u', 'root')
if ($Distro) { $wslBase = @('-d', $Distro) + $wslBase }

function Invoke-WslStep([string]$Script, [string]$StdIn) {
    if ($DryRun) { Write-Host "  [dry run] wsl bash -lc: $Script$(if ($StdIn) { '   (passphrase on stdin)' })"; return }
    if ($StdIn) {
        # UTF-8 without BOM, also in Windows PowerShell 5.1
        $OutputEncoding = New-Object System.Text.UTF8Encoding $false
        $StdIn | & wsl.exe @wslBase -- bash -lc $Script
    } else {
        & wsl.exe @wslBase -- bash -lc $Script
    }
    if ($LASTEXITCODE -ne 0) { throw "WSL step failed (exit $LASTEXITCODE): $Script" }
}

function Get-WslOutput([string]$Script) {
    $out = & wsl.exe @wslBase -- bash -lc $Script
    if ($LASTEXITCODE -ne 0) { throw "WSL step failed (exit $LASTEXITCODE): $Script" }
    return (($out | Out-String).Trim())
}

function ConvertTo-WslPath([string]$Path) {
    return Get-WslOutput ("wslpath -a '" + ($Path -replace '\\', '/') + "'")
}

function Invoke-Git([string[]]$GitArgs) {
    if ($DryRun) { Write-Host "  [dry run] git $($GitArgs -join ' ')"; return }
    & git @GitArgs
    if ($LASTEXITCODE -ne 0) { throw "git failed (exit $LASTEXITCODE): git $($GitArgs -join ' ')" }
}

# (Windows PowerShell 5.1 knows $PSScriptRoot only here, not in param defaults)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $AptCheckout) { $AptCheckout = Join-Path $repo '..\apt' }
if (-not (Test-Path (Join-Path $AptCheckout 'dists'))) { throw "no APT checkout at $AptCheckout (give -AptCheckout)" }
$apt = (Resolve-Path $AptCheckout).Path
$repoWsl = ConvertTo-WslPath $repo
$aptWsl = ConvertTo-WslPath $apt
Write-Host "source:   $repo ($repoWsl)"
Write-Host "APT repo: $apt ($aptWsl)"

if ($Build) {
    Write-Host "== building the package in WSL (some minutes)"
    Invoke-WslStep "source /root/.cargo/env && export CARGO_TARGET_DIR=/root/mistarcs-target && cd '$repoWsl' && packaging/deb/build-deb.sh /root/mistarcs-deb"
}

$deb = Get-WslOutput 'ls -t /root/mistarcs-deb/*.deb 2>/dev/null | head -1 || true'
if (-not $deb) {
    if ($DryRun -and $Build) { $deb = '/root/mistarcs-deb/<the package just built>.deb' }
    else { throw 'no package in /root/mistarcs-deb: run with -Build' }
}
$name = Split-Path $deb -Leaf
$version = if ($name -match '^mistarcs_(.+)_amd64\.deb$') { $Matches[1] } else { $name }
Write-Host "package:  $name"

Write-Host "== bringing the APT checkout up to date"
Invoke-Git @('-C', $apt, 'pull', '--ff-only', '--quiet')

if ($CredentialTarget -and $DryRun) {
    # a dry run does not read the Credential Manager
    Write-Host "== signing (passphrase from the Credential Manager entry '$CredentialTarget')"
    Invoke-WslStep "cd '$repoWsl' && packaging/deb/publish.sh '$aptWsl' '$deb' --passphrase-stdin" 'x'
} elseif ($CredentialTarget) {
    if (-not (Get-Command Get-StoredCredential -ErrorAction SilentlyContinue)) {
        Import-Module CredentialManager -ErrorAction SilentlyContinue
    }
    if (-not (Get-Command Get-StoredCredential -ErrorAction SilentlyContinue)) {
        throw 'the PowerShell module CredentialManager is missing: Install-Module CredentialManager -Scope CurrentUser'
    }
    $cred = Get-StoredCredential -Target $CredentialTarget
    if (-not $cred) { throw "no entry '$CredentialTarget' in the Windows Credential Manager" }
    Write-Host "== signing (passphrase from the Credential Manager entry '$CredentialTarget')"
    $passphrase = $cred.GetNetworkCredential().Password
    try {
        Invoke-WslStep "cd '$repoWsl' && packaging/deb/publish.sh '$aptWsl' '$deb' --passphrase-stdin" $passphrase
    } finally {
        $passphrase = $null
        $cred = $null
    }
} else {
    Write-Host "== signing (gpg asks for the passphrase of the APT signing key in this window)"
    Invoke-WslStep "cd '$repoWsl' && packaging/deb/publish.sh '$aptWsl' '$deb'"
}

Write-Host "== committing"
Invoke-Git @('-C', $apt, 'add', '-A')
Invoke-Git @('-C', $apt, 'commit', '--quiet', '-m', "mistarcs $version (alpha test channel)")
if ($NoPush) {
    Write-Host "committed, not pushed (-NoPush): git -C `"$apt`" push"
} else {
    Write-Host "== pushing"
    Invoke-Git @('-C', $apt, 'push', '--quiet')
    Write-Host "published: https://mistarcs.github.io/apt serves mistarcs $version in about a minute"
}
