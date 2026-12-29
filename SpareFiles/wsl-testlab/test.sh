#!/usr/bin/env bash
# Tests all connectors against the local lab (run setup.sh first).
# Usage: bash test.sh /path/to/mistarcs            (defaults to the WSL build)
set -uo pipefail

M="${1:-/opt/lab/target/debug/mistarcs}"
source /opt/lab/lab.env
export MISTARCS_HOME=/opt/lab/home MISTARCS_PASSWORD=labpass123456
S3KEYS=(--opt access_key_id=MISTARCSKEY --opt secret_access_key=MISTARCSSECRET0123)

rm -rf "$MISTARCS_HOME"
"$M" init >/dev/null
"$M" node add s3     --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=http://127.0.0.1:9000 "${S3KEYS[@]}" >/dev/null
"$M" node add s3tls  --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=https://localhost:9443 "${S3KEYS[@]}" >/dev/null
"$M" node add dav    --kind webdav --opt endpoint=http://127.0.0.1:8080 --opt username=dav --opt password=davpass >/dev/null
"$M" node add davtls --kind webdav --opt endpoint=https://localhost:8443 --opt username=dav --opt password=davpass >/dev/null
"$M" node add ftp    --kind ftp    --opt endpoint=ftp://127.0.0.1:21 --opt user=ftpuser --opt password=ftppass --opt root=/home/ftpuser/mistarcs >/dev/null
"$M" node add sftp   --kind sftp   --opt host=127.0.0.1 --opt port=2222 --opt user=sftpuser --opt password=sftppass --opt host_key="$SFTP_HOSTKEY" >/dev/null
"$M" node add mail   --kind imap   --opt host=localhost --opt user=mailuser --opt password=mailpass >/dev/null
# negative test: an https endpoint whose certificate is NOT trusted
"$M" node add bad    --kind s3     --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=https://localhost:9444 "${S3KEYS[@]}" >/dev/null

echo "===== node test (all except 'bad') ====="
for n in s3 s3tls dav davtls ftp sftp mail; do "$M" node test "$n"; done

echo "===== negative TLS test: untrusted certificate must be refused ====="
if "$M" node test bad >/tmp/bad.out 2>&1; then
  echo "FAIL: client accepted an untrusted certificate"; cat /tmp/bad.out
else
  echo "OK: refused -> $(grep -oiE 'UnknownIssuer|invalid peer certificate[^)]*' /tmp/bad.out | head -1)"
fi
"$M" node remove bad >/dev/null 2>&1

echo "===== full cycle over the TLS paths (k=2 of 5): s3tls davtls ftp sftp mail ====="
head -c 20000000 /dev/urandom > /opt/lab/orig.bin
"$M" -q put /opt/lab/orig.bin /test/orig.bin --nodes s3tls,davtls,ftp,sftp,mail -k 2 | tail -1
"$M" health --deep | head -1
# lose the two https nodes (delete fragment files on disk)
find /opt/lab/s3tls-data -type f -delete; find /opt/lab/webdav-tls-data -type f -delete
echo "after wiping s3tls+davtls:"; "$M" health --deep | head -1
"$M" repair --deep | tail -1
echo "after repair:"; "$M" health --deep | head -1
"$M" -q get /test/orig.bin -o /opt/lab/restored.bin 2>/dev/null
cmp -s /opt/lab/orig.bin /opt/lab/restored.bin && echo "RESTORE IDENTICAL" || echo "RESTORE MISMATCH"

echo "===== read-repair + scan over TLS ====="
find /opt/lab/s3tls-data -type f -delete
"$M" -q get /test/orig.bin -o /opt/lab/restored2.bin --repair 2>&1 | grep -i "read-repair" || echo "(read-repair: nothing reported)"
cmp -s /opt/lab/orig.bin /opt/lab/restored2.bin && echo "RESTORE IDENTICAL (read-repair run)" || echo "RESTORE MISMATCH"
"$M" scan --deep --repair | tail -1

# Note: rclone's s3/webdav servers cache directory listings (~5 min), so the
# shallow `health` can briefly still show wiped fragments as present; `--deep`
# reads the bytes and is authoritative.
