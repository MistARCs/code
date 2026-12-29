# Builds what the sandbox test runs, on this Windows machine (nothing is
# compiled inside the sandbox): mistarcs.exe, the native plugins (.dll) and the
# WASM plugins (.wasm), into target\sandbox\app:
#   app\mistarcs.exe
#   app\plugins-native\storage_*.dll
#   app\plugins-wasm\storage_*.wasm
$ErrorActionPreference = 'Stop'
$root = Resolve-Path "$PSScriptRoot\..\.."
Set-Location $root
$kinds = 'local', 'ftp', 'webdav', 's3', 'sftp', 'imap', 'telegram', 'onedrive', 'gdrive', 'dropbox'
$pkgs = $kinds | ForEach-Object { '-p'; "mistarcs-plugin-$_" }

cargo build --release -p mistarcs @pkgs
if ($LASTEXITCODE -ne 0) { throw 'native build failed' }
$http = $kinds | Where-Object { $_ -ne 'sftp' } | ForEach-Object { '-p'; "mistarcs-plugin-$_" }
cargo build --release --target wasm32-unknown-unknown @http
if ($LASTEXITCODE -ne 0) { throw 'wasm build failed' }
# the SFTP plugin's SSH library needs the host's small WASI subset
cargo build --release --target wasm32-wasip1 -p mistarcs-plugin-sftp
if ($LASTEXITCODE -ne 0) { throw 'wasip1 build failed' }

$app = Join-Path $root 'target\sandbox\app'
Remove-Item -Recurse -Force $app -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$app\plugins-native", "$app\plugins-wasm" | Out-Null
Copy-Item target\release\mistarcs.exe $app
foreach ($k in $kinds) {
    Copy-Item "target\release\storage_$k.dll" "$app\plugins-native\"
    $wasm = if ($k -eq 'sftp') { 'target\wasm32-wasip1\release' } else { 'target\wasm32-unknown-unknown\release' }
    Copy-Item "$wasm\storage_$k.wasm" "$app\plugins-wasm\"
}
Get-ChildItem -Recurse $app -File | ForEach-Object { '{0,10}  {1}' -f $_.Length, $_.FullName.Substring($app.Length + 1) }
