#!/usr/bin/env bash
# The Tails case: the static musl binary (it has no native plugin loader) with
# WASM plugins, built elsewhere (e.g. on Windows) and installed as official
# plugins. Local-folder and FTP/FTPS nodes, a full cycle, and FTP through the logging
# SOCKS proxy — all from inside the WASM sandbox.
# Run as root after setup.sh:
#   bash plugin-wasm-test.sh [static binary] [dir with the .wasm files]
set -uo pipefail
B="${1:-$HOME/mistarcs-target/x86_64-unknown-linux-musl/release/mistarcs}"
W="${2:-/mnt/c/Users/Chris/MistARCs/Client/target/wasm32-unknown-unknown/release}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log

APP=/opt/lab/tails-app
rm -rf "$APP"; mkdir -p "$APP/plugins"
cp "$B" "$APP/mistarcs"
cp "$W/storage_local.wasm" "$W/storage_ftp.wasm" "$APP/plugins/"
# a native build of the FTP plugin next to it: the static binary must ignore it
[ -f "$HOME/mistarcs-gnu/debug/libstorage_ftp.so" ] && cp "$HOME/mistarcs-gnu/debug/libstorage_ftp.so" "$APP/plugins/"
M="$APP/mistarcs"
export MISTARCS_HOME=/opt/lab/wasm-home MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME" /opt/lab/wasm-data /home/ftpuser/mistarcs-wasm /home/ftpuser/mistarcs-wasm-tls
"$M" init >/dev/null

echo "===== the binary is static; plugins are official WASM ====="
ldd "$M" 2>&1 | sed 's/^\s*/  /'
"$M" plugins list | tail -n +2

for n in a b c; do "$M" -q node add $n --kind local --opt path=/opt/lab/wasm-data/$n >/dev/null 2>&1; done
"$M" -q node add f  --kind ftp --opt endpoint=ftp://localhost:21  --opt user=ftpuser --opt password=ftppass --opt root=/home/ftpuser/mistarcs-wasm >/dev/null 2>&1
"$M" -q node add fs --kind ftp --opt endpoint=ftps://localhost:21 --opt user=ftpuser --opt password=ftppass --opt root=/home/ftpuser/mistarcs-wasm-tls >/dev/null 2>&1

echo "===== node test (all served by WASM plugins) ====="
for n in a f fs; do "$M" node test $n; done

echo "===== full cycle: a b f fs (k=2 of 4) ====="
head -c 9000000 /dev/urandom > /opt/lab/wasm-orig.bin
"$M" -q put /opt/lab/wasm-orig.bin /w.bin --nodes a,b,f,fs -k 2 2>/dev/null | tail -1
rm -f /opt/lab/wasm-data/a/* /home/ftpuser/mistarcs-wasm/*
"$M" health --deep | head -1
"$M" -q get /w.bin -o /opt/lab/wasm-back.bin 2>/dev/null
cmp -s /opt/lab/wasm-orig.bin /opt/lab/wasm-back.bin && echo "RESTORE IDENTICAL (folder and FTP node wiped)" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | head -1

echo "===== FTP from the sandbox through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
sleep 1
"$M" node test f; "$M" node test fs
grep -v listening "$LOGF" | awk '{print $2, $3, $4}' | sed -E 's/:3[0-9]{4}$/:<data port>/' | sort | uniq -c
"$M" -q get /w.bin -o /opt/lab/wasm-back2.bin 2>/dev/null
cmp -s /opt/lab/wasm-orig.bin /opt/lab/wasm-back2.bin && echo "RESTORE IDENTICAL through the proxy" || echo "RESTORE MISMATCH through the proxy"
systemctl stop mistarcs-socks
"$M" node test f >/dev/null 2>&1 && echo "FAIL: ftp worked without the proxy" || echo "ok: ftp refused without the proxy"
