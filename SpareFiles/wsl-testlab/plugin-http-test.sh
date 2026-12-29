#!/usr/bin/env bash
# S3, WebDAV and local as plugins (HTTP through the host): plain HTTP and HTTPS,
# an untrusted certificate refused (the host's TLS policy applies to plugin
# HTTP), a full cycle, and the route through the logging SOCKS proxy.
# Run it for both loaders:
#   bash plugin-http-test.sh <static binary> <dir with .wasm>  wasm   # the Tails case
#   bash plugin-http-test.sh <glibc binary>  <dir with .so>    so     # native plugins
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log
S3KEYS=(--opt access_key_id=MISTARCSKEY --opt secret_access_key=MISTARCSSECRET0123)
PRE=""; [ "$EXT" = so ] && PRE="lib"

APP=/opt/lab/http-app-$EXT
rm -rf "$APP"; mkdir -p "$APP/plugins"
cp "$B" "$APP/mistarcs"
for n in local s3 webdav; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"
export MISTARCS_HOME=/opt/lab/http-home-$EXT MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME" /opt/lab/http-local-$EXT
"$M" init >/dev/null

echo "===== $EXT plugins (official) ====="
"$M" plugins list | tail -n +2
"$M" -q node add s3     --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=http://127.0.0.1:9000 "${S3KEYS[@]}" >/dev/null 2>&1
"$M" -q node add s3tls  --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=https://localhost:9443 "${S3KEYS[@]}" >/dev/null 2>&1
"$M" -q node add dav    --kind webdav --opt endpoint=http://127.0.0.1:8080 --opt username=dav --opt password=davpass >/dev/null 2>&1
"$M" -q node add davtls --kind webdav --opt endpoint=https://localhost:8443 --opt username=dav --opt password=davpass >/dev/null 2>&1
"$M" -q node add bad    --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=https://localhost:9444 "${S3KEYS[@]}" >/dev/null 2>&1
"$M" -q node add l      --kind local  --opt path=/opt/lab/http-local-$EXT >/dev/null 2>&1

echo "===== node test: S3 and WebDAV over HTTP and HTTPS, local ====="
for n in s3 s3tls dav davtls l; do "$M" node test $n; done

echo "===== untrusted certificate must be refused ====="
out=$("$M" node test bad 2>&1)
echo "$out" | grep -q " ok " && echo "FAIL: accepted an untrusted certificate" || echo "OK: refused -> $(echo "$out" | grep -oE 'UnknownIssuer|invalid peer certificate[^)]*' | head -1)"
"$M" node remove bad >/dev/null 2>&1

echo "===== full cycle: s3tls davtls l s3 (k=2 of 4) ====="
head -c 9000000 /dev/urandom > /opt/lab/http-orig.bin
"$M" -q put /opt/lab/http-orig.bin /h.bin --nodes s3tls,davtls,l,s3 -k 2 2>/dev/null | tail -1
find /opt/lab/s3tls-data -type f -delete; find /opt/lab/webdav-tls-data -type f -delete
"$M" health --deep | head -1
"$M" -q get /h.bin -o /opt/lab/http-back.bin 2>/dev/null
cmp -s /opt/lab/http-orig.bin /opt/lab/http-back.bin && echo "RESTORE IDENTICAL (both HTTPS nodes wiped)" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | head -1

echo "===== through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
sleep 1
"$M" node list 2>&1 | grep WARNING || echo "(no proxy warning: everything is routed)"
"$M" node test s3tls; "$M" node test davtls
grep -v listening "$LOGF" | awk '{print $2, $3, $4}' | sort | uniq -c
"$M" -q get /h.bin -o /opt/lab/http-back2.bin 2>/dev/null
cmp -s /opt/lab/http-orig.bin /opt/lab/http-back2.bin && echo "RESTORE IDENTICAL through the proxy" || echo "RESTORE MISMATCH through the proxy"
systemctl stop mistarcs-socks
"$M" node test s3tls >/dev/null 2>&1 && echo "FAIL: s3 worked without the proxy" || echo "ok: s3 refused without the proxy"
