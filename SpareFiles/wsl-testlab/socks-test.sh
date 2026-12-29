#!/usr/bin/env bash
# Verifies that the network connectors really go through the SOCKS5 proxy:
# a logging SOCKS5 server (socks-logger.py) records every connection.
# Run as root after setup.sh:  bash socks-test.sh /path/to/mistarcs
set -uo pipefail
M="${1:-/root/mistarcs-target/x86_64-unknown-linux-musl/release/mistarcs}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log
source /opt/lab/lab.env
export MISTARCS_HOME=/opt/lab/socks-home MISTARCS_PASSWORD=labpass123456
S3KEYS=(--opt access_key_id=MISTARCSKEY --opt secret_access_key=MISTARCSSECRET0123)

start_logger() {
  systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
  systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
  sleep 1
}
node_ok() { "$M" node test "$1" 2>/dev/null | grep -q " ok "; }

rm -rf "$MISTARCS_HOME"; : > "$LOGF"
"$M" init >/dev/null
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
"$M" -q node add s3     --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=http://127.0.0.1:9000 "${S3KEYS[@]}" >/dev/null 2>&1
"$M" -q node add s3tls  --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=https://localhost:9443 "${S3KEYS[@]}" >/dev/null 2>&1
"$M" -q node add davtls --kind webdav --opt endpoint=https://localhost:8443 --opt username=dav --opt password=davpass >/dev/null 2>&1
"$M" -q node add sftp   --kind sftp   --opt host=localhost --opt port=2222 --opt user=sftpuser --opt password=sftppass --opt host_key="$SFTP_HOSTKEY" >/dev/null 2>&1
"$M" -q node add mail   --kind imap   --opt host=localhost --opt user=mailuser --opt password=mailpass >/dev/null 2>&1
"$M" -q node add ftp    --kind ftp    --opt endpoint=ftp://127.0.0.1:21 --opt user=ftpuser --opt password=ftppass --opt root=/home/ftpuser/mistarcs >/dev/null 2>&1

start_logger
echo "===== startup warning (only ftp may be listed) ====="
"$M" node list 2>&1 | grep WARNING || echo "(no warning)"

echo "===== node test through the proxy (stream isolation on) ====="
for n in s3 s3tls davtls sftp mail ftp; do "$M" node test "$n" 2>/dev/null | grep -E "^$n "; done

echo "===== what the proxy saw ====="
grep -v listening "$LOGF" | grep -v "connect failed" | awk '{print $2, $3, $4}' | sort | uniq -c
echo "distinct isolation tags: $(grep -oE 'user=[^ ]+' "$LOGF" | sort -u | grep -vc 'user=-')"
grep -q "target=127.0.0.1:21" "$LOGF" && echo "FAIL: ftp went through the proxy?!" || echo "ftp not in the proxy log (expected: it connects directly)"

echo "===== full cycle through the proxy: s3tls davtls sftp mail (k=2 of 4) ====="
head -c 8000000 /dev/urandom > /opt/lab/socks-orig.bin
before=$(grep -c target= "$LOGF")
"$M" -q put /opt/lab/socks-orig.bin /s.bin --nodes s3tls,davtls,sftp,mail -k 2 2>/dev/null | tail -1
find /opt/lab/s3tls-data -type f -delete
"$M" -q get /s.bin -o /opt/lab/socks-back.bin 2>/dev/null
cmp -s /opt/lab/socks-orig.bin /opt/lab/socks-back.bin && echo "RESTORE IDENTICAL" || echo "RESTORE MISMATCH"
echo "proxy connections during the cycle: $(( $(grep -c target= "$LOGF") - before ))"

echo "===== proxy down: routed nodes must fail, not fall back to direct ====="
systemctl stop mistarcs-socks
for n in s3 s3tls davtls sftp mail; do
  if node_ok "$n"; then echo "FAIL: $n worked without the proxy (direct fallback!)"; else echo "ok: $n refused without proxy"; fi
done
node_ok ftp && echo "ftp still works (direct, as warned)" || echo "ftp failed"

echo "===== stream isolation off: no SOCKS credentials ====="
sed -i 's/stream_isolation = true/stream_isolation = false/' "$MISTARCS_HOME/config.toml"
: > "$LOGF"; start_logger
"$M" node test s3tls 2>/dev/null | grep -E "^s3tls "
grep -oE 'user=[^ ]+' "$LOGF" | sort -u | tr '\n' ' '; echo
systemctl stop mistarcs-socks
