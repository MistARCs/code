#!/usr/bin/env bash
# Tests the FTP plugin (plugins/storage-ftp) against the lab's vsftpd: plain
# FTP, FTPS, a full cycle, and the route through the logging SOCKS proxy.
# Needs a glibc build (static musl builds cannot load plugins), e.g.:
#   CARGO_TARGET_DIR=$HOME/mistarcs-gnu cargo build -p mistarcs -p mistarcs-plugin-ftp -p mistarcs-plugin-s3
# Run as root after setup.sh:  bash plugin-ftp-test.sh [target/debug dir]
set -uo pipefail
T="${1:-$HOME/mistarcs-gnu/debug}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log
S3KEYS=(--opt access_key_id=MISTARCSKEY --opt secret_access_key=MISTARCSSECRET0123)

# an "installed" MistARCs with the FTP (and, for the third node, S3) plugin
APP=/opt/lab/app
rm -rf "$APP"; mkdir -p "$APP/plugins"
cp "$T/mistarcs" "$APP/"; cp "$T/libstorage_ftp.so" "$T/libstorage_s3.so" "$APP/plugins/"
M="$APP/mistarcs"
export MISTARCS_HOME=/opt/lab/ftp-home MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME" /home/ftpuser/mistarcs-plugin /home/ftpuser/mistarcs-plugin-tls
"$M" init >/dev/null

echo "===== plugins list (official) ====="
"$M" plugins list | tail -n +2

"$M" -q node add f  --kind ftp --opt endpoint=ftp://localhost:21  --opt user=ftpuser --opt password=ftppass --opt root=/home/ftpuser/mistarcs-plugin >/dev/null 2>&1
"$M" -q node add fs --kind ftp --opt endpoint=ftps://localhost:21 --opt user=ftpuser --opt password=ftppass --opt root=/home/ftpuser/mistarcs-plugin-tls >/dev/null 2>&1
"$M" -q node add s3tls --kind s3 --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=https://localhost:9443 "${S3KEYS[@]}" >/dev/null 2>&1

echo "===== node test: plain FTP and FTPS through the plugin ====="
"$M" node test f; "$M" node test fs

echo "===== full cycle: f fs s3tls (k=2 of 3) ====="
head -c 9000000 /dev/urandom > /opt/lab/ftp-orig.bin
"$M" -q put /opt/lab/ftp-orig.bin /x.bin --nodes f,fs,s3tls -k 2 2>/dev/null | tail -1
echo "files on the FTP server: $(ls /home/ftpuser/mistarcs-plugin | wc -l) plain, $(ls /home/ftpuser/mistarcs-plugin-tls | wc -l) tls"
rm -f /home/ftpuser/mistarcs-plugin/*
"$M" health --deep | head -1
"$M" -q get /x.bin -o /opt/lab/ftp-back.bin 2>/dev/null
cmp -s /opt/lab/ftp-orig.bin /opt/lab/ftp-back.bin && echo "RESTORE IDENTICAL (plain FTP node wiped)" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | head -1

echo "===== through the logging SOCKS proxy (stream isolation on) ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
sleep 1
"$M" node list 2>&1 | grep WARNING || echo "(no proxy warning: FTP is routed now)"
"$M" node test f; "$M" node test fs
echo "what the proxy saw (ftp control on :21 plus passive data ports):"
grep -v listening "$LOGF" | awk '{print $2, $3, $4}' | sed -E 's/:3[0-9]{4}$/:<data port>/' | sort | uniq -c
"$M" -q get /x.bin -o /opt/lab/ftp-back2.bin 2>/dev/null
cmp -s /opt/lab/ftp-orig.bin /opt/lab/ftp-back2.bin && echo "RESTORE IDENTICAL through the proxy" || echo "RESTORE MISMATCH through the proxy"

echo "===== proxy down: the FTP node must fail, not go direct ====="
systemctl stop mistarcs-socks
"$M" node test f 2>&1 | grep -E "^f " | sed 's/^/  /'
"$M" node test f >/dev/null 2>&1 && echo "FAIL: ftp worked without the proxy" || echo "ok: ftp refused without proxy"
