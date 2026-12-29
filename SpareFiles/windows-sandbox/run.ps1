# Runs the MistARCs test on a clean Windows in Windows Sandbox:
#   1. build.ps1 builds mistarcs.exe and the plugins on this machine
#   2. the sandbox gets the build (read-only), this folder (read-only) and a
#      results folder (writable); test.ps1 runs at logon and shuts the
#      sandbox down when done
#   3. this script waits for the results and prints them
# Usage:  pwsh SpareFiles\windows-sandbox\run.ps1 [-SkipBuild] [-TimeoutMinutes 20]
param([switch]$SkipBuild, [int]$TimeoutMinutes = 20)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\..\.."
if (Get-Process WindowsSandbox, WindowsSandboxClient, WindowsSandboxRemoteSession -ErrorAction SilentlyContinue) {
    throw 'Windows Sandbox is already running (only one instance is possible): close it first'
}
if (-not $SkipBuild) { & "$PSScriptRoot\build.ps1" }
$sandbox = Join-Path $root 'target\sandbox'
$app = Join-Path $sandbox 'app'
$results = Join-Path $sandbox 'results'
if (-not (Test-Path "$app\mistarcs.exe")) { throw "no build in ${app}: run without -SkipBuild" }
Remove-Item -Recurse -Force $results -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $results | Out-Null

# where the WSL lab might be reachable from the sandbox, and the SFTP host key
$wslIp = ''
try { $wslIp = ((wsl.exe -d Ubuntu-24.04 -- hostname -I) -split '\s+' | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1) } catch {}
$hostKey = ''
try {
    # read on the WSL machine itself (Windows' ssh-keyscan lacks the server's key exchange)
    $fp = wsl.exe -d Ubuntu-24.04 -u root -- ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
    if ($fp) { $hostKey = ($fp -split '\s+')[1] }
} catch {}
@{ wsl_ip = $wslIp; sftp_host_key = $hostKey } | ConvertTo-Json | Set-Content -Encoding ascii "$results\host.json"
Write-Host "WSL lab address: $(if ($wslIp) { $wslIp } else { '(not found)' }); SFTP host key: $(if ($hostKey) { $hostKey } else { '(not found)' })"

$wsb = Join-Path $sandbox 'mistarcs-lab.wsb'
(Get-Content -Raw "$PSScriptRoot\mistarcs-lab.wsb.template").
    Replace('{{APP}}', $app).Replace('{{SCRIPTS}}', $PSScriptRoot).Replace('{{RESULTS}}', $results) |
    Set-Content -Encoding utf8 $wsb
Write-Host "starting Windows Sandbox ($wsb) ..."
Start-Process WindowsSandbox.exe -ArgumentList "`"$wsb`""

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
while (-not (Test-Path "$results\done.txt") -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
if (Test-Path "$results\result.txt") { Get-Content "$results\result.txt" }
if (-not (Test-Path "$results\done.txt")) {
    Write-Warning "no result after $TimeoutMinutes minutes (the sandbox may still be open)"
    exit 2
}
$summary = Get-Content "$results\done.txt"
Write-Host "`n$summary"
if ($summary -notmatch ', 0 FAIL') { exit 1 }
