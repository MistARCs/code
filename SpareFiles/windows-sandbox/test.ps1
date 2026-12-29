# Runs inside Windows Sandbox (a clean Windows, Windows PowerShell 5.1): the
# build from the host, once with the native plugins (.dll) and once with the
# WASM plugins. Checks that it starts on a fresh system, lists the plugins,
# tests local nodes and a full cycle with a lost node, and, if reachable, the
# WSL lab's services. Writes results\result.txt and results\done.txt, then
# shuts the sandbox down.
$ErrorActionPreference = 'Continue'
$R = 'C:\mistarcs\results'
$log = "$R\result.txt"
$script:fails = 0
$script:oks = 0
function Say([string]$t) { Add-Content -Path $log -Value $t -Encoding UTF8 }
function Check([bool]$ok, [string]$what) {
    if ($ok) { $script:oks++; Say "  OK    $what" } else { $script:fails++; Say "  FAIL  $what" }
}
function Mis([string[]]$a) {
    # runs mistarcs; returns output lines, sets $script:code
    $out = & $script:M @a 2>&1 | ForEach-Object { "$_" }
    $script:code = $LASTEXITCODE
    return $out
}
function Reachable([string]$h, [int]$port) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { return $c.ConnectAsync($h, $port).Wait(2000) -and $c.Connected } catch { return $false } finally { $c.Close() }
}
function NewRandomFile([string]$path, [int]$size) {
    $b = New-Object byte[] $size
    (New-Object System.Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    [IO.File]::WriteAllBytes($path, $b)
}
function Same([string]$a, [string]$b) {
    (Test-Path $b) -and ((Get-FileHash $a).Hash -eq (Get-FileHash $b).Hash)
}

try {
    Say "MistARCs on a clean Windows (Windows Sandbox), $(Get-Date -Format s)"
    $os = Get-CimInstance Win32_OperatingSystem
    Say "OS: $($os.Caption) $($os.Version), PowerShell $($PSVersionTable.PSVersion)"
    $hostInfo = Get-Content -Raw "$R\host.json" | ConvertFrom-Json
    $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop

    foreach ($flavor in 'native', 'wasm') {
        Say ""
        Say "===== $flavor plugins ====="
        $run = "C:\run-$flavor"
        Remove-Item -Recurse -Force $run -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force "$run\plugins" | Out-Null
        Copy-Item C:\mistarcs\app\mistarcs.exe $run
        Copy-Item "C:\mistarcs\app\plugins-$flavor\*" "$run\plugins\"
        $script:M = "$run\mistarcs.exe"
        $env:MISTARCS_HOME = "$run\home"
        $env:MISTARCS_PASSWORD = 'sandbox-test-123456'

        $v = Mis @('--version')
        Check ($script:code -eq 0) "starts on a clean Windows: $v (exit $script:code)"
        if ($script:code -ne 0) {
            if ($script:code -eq -1073741515) { Say '        0xC0000135: a DLL is missing (e.g. the Visual C++ runtime)' }
            continue
        }
        $null = Mis @('init')
        Check ($script:code -eq 0) 'init'
        $list = Mis @('plugins', 'list')
        $list | ForEach-Object { Say "        $_" }
        $active = @($list | Where-Object { $_ -match '\sactive\s' }).Count
        Check ($active -eq 10) "plugins list: $active of 10 plugins active"

        # local nodes and a full cycle
        foreach ($n in 'a', 'b', 'c') {
            $null = Mis @('-q', 'node', 'add', $n, '--kind', 'local', '--opt', "path=$run\nodes\$n")
            $t = Mis @('node', 'test', $n)
            Check (($t -join ' ') -match '\sok\s') "node test $n (local): $($t -join ' ')"
        }
        NewRandomFile "$run\orig.bin" 20000000
        $null = Mis @('-q', 'put', "$run\orig.bin", '/s.bin', '--nodes', 'a,b,c', '-k', '2')
        Check ($script:code -eq 0) 'put 20 MB, k=2 of 3'
        Remove-Item -Recurse -Force "$run\nodes\a\*"
        $h = Mis @('health', '--deep')
        Check (($h -join ' ') -match 'DEGRADED') "node a lost: $(($h | Select-Object -First 1))"
        $null = Mis @('-q', 'get', '/s.bin', '-o', "$run\back.bin")
        Check (Same "$run\orig.bin" "$run\back.bin") 'restore byte-identical with node a lost'
        $rep = Mis @('repair', '--deep')
        Say "        $(($rep | Select-Object -Last 1))"
        $h = Mis @('health', '--deep')
        Check (($h -join ' ') -match 'healthy') "after repair: $(($h | Select-Object -First 1))"

        # the WSL lab, if the sandbox can reach it
        $lab = @()
        foreach ($ip in @($hostInfo.wsl_ip, $gw) | Where-Object { $_ }) {
            $open = @(9000, 8080, 2222, 21 | Where-Object { Reachable $ip $_ })
            Say "  lab at ${ip}: open ports $(if ($open) { $open -join ', ' } else { 'none' }) (of 9000 s3, 8080 webdav, 2222 sftp, 21 ftp)"
            if ($open.Count -gt 0 -and $lab.Count -eq 0) {
                if ($open -contains 9000) { $lab += , @('s3', 's3', "bucket=mistarcs", "region=us-east-1", "endpoint=http://${ip}:9000", 'access_key_id=MISTARCSKEY', 'secret_access_key=MISTARCSSECRET0123') }
                if ($open -contains 8080) { $lab += , @('dav', 'webdav', "endpoint=http://${ip}:8080", 'username=dav', 'password=davpass') }
                if ($open -contains 2222 -and $hostInfo.sftp_host_key) { $lab += , @('sftp', 'sftp', "host=$ip", 'port=2222', 'user=sftpuser', 'password=sftppass', "host_key=$($hostInfo.sftp_host_key)", "root=sandbox-$flavor") }
                if ($open -contains 21) { $lab += , @('ftp', 'ftp', "endpoint=ftp://${ip}:21", 'user=ftpuser', 'password=ftppass', "root=/home/ftpuser/sandbox-$flavor") }
            }
        }
        if ($lab.Count -eq 0) {
            Say '  lab: not reachable from the sandbox, skipped'
        } else {
            $names = @()
            foreach ($node in $lab) {
                $a = @('-q', 'node', 'add', $node[0], '--kind', $node[1])
                foreach ($o in $node[2..($node.Count - 1)]) { $a += '--opt'; $a += $o }
                $null = Mis $a
                $t = Mis @('node', 'test', $node[0])
                Check (($t -join ' ') -match '\sok\s') "node test $($node[0]) ($($node[1]), lab): $($t -join ' ')"
                if (($t -join ' ') -match '\sok\s') { $names += $node[0] }
            }
            if ($names.Count -ge 2) {
                $null = Mis @('-q', 'put', "$run\orig.bin", '/lab.bin', '--nodes', (($names + 'b') -join ','), '-k', '2')
                Check ($script:code -eq 0) "put to the lab nodes ($($names -join ', ')) and b"
                Remove-Item -Recurse -Force "$run\nodes\b\*"
                $null = Mis @('-q', 'get', '/lab.bin', '-o', "$run\lab-back.bin")
                Check (Same "$run\orig.bin" "$run\lab-back.bin") 'restore from the lab nodes byte-identical (b lost)'
            }
        }
    }
} catch {
    $script:fails++
    Say "  FAIL  script error: $_"
} finally {
    $summary = "sandbox test: $script:oks ok, $script:fails FAIL"
    Say ""
    Say $summary
    Set-Content -Path "$R\done.txt" -Value $summary -Encoding ascii
    Start-Sleep -Seconds 3
    Stop-Computer -Force
}
