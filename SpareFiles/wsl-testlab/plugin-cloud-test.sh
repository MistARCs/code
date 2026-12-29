#!/usr/bin/env bash
# OneDrive, Google Drive and Dropbox as plugins (OAuth refresh and the REST
# APIs over the host's HTTP), against local stand-ins for the three APIs
# (onedrive-mock.py, gdrive-mock.py, dropbox-mock.py; short-lived tokens, so
# the refresh is exercised; paged listings; OneDrive downloads answer with a
# redirect). The built-in connectors (OpenDAL) have the real API addresses
# compiled in, so they cannot be pointed at the stand-ins: compatibility with
# data they wrote is checked against OpenDAL's source, not here.
#   bash plugin-cloud-test.sh <static binary> <dir with .wasm> wasm
#   bash plugin-cloud-test.sh <glibc binary>  <dir with .so>   so
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log
PRE=""; [ "$EXT" = so ] && PRE="lib"
CID=lab-client; CSEC=lab-secret-value; RTOK=lab-refresh-token-value

declare -A PORT=([onedrive]=8091 [gdrive]=8092 [dropbox]=8093)
for s in onedrive gdrive dropbox; do
  systemctl stop mistarcs-$s >/dev/null 2>&1; systemctl reset-failed mistarcs-$s >/dev/null 2>&1
  rm -rf /opt/lab/$s-data; : > /opt/lab/logs/$s-mock.log
  systemd-run --unit=mistarcs-$s /usr/bin/python3 "$HERE/$s-mock.py" ${PORT[$s]} /opt/lab/$s-data $CID $CSEC $RTOK /opt/lab/logs/$s-mock.log >/dev/null
done
sleep 1

APP=/opt/lab/cloud-app-$EXT
rm -rf "$APP"; mkdir -p "$APP/plugins"; cp "$B" "$APP/mistarcs"
for n in onedrive gdrive dropbox local; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"
export MISTARCS_HOME=/opt/lab/cloud-home-$EXT MISTARCS_PASSWORD=labpass123456 MISTARCS_RTOK=$RTOK MISTARCS_CSEC=$CSEC
rm -rf "$MISTARCS_HOME" /opt/lab/cloud-local-$EXT
"$M" init >/dev/null
OAUTH=(--opt client_id=$CID --opt client_secret=env:MISTARCS_CSEC --opt refresh_token=env:MISTARCS_RTOK)
U="http://127.0.0.1"

echo "===== $EXT plugins (official) ====="
"$M" plugins list | tail -n +2 | grep -E "onedrive|gdrive|dropbox|local"
"$M" -q node add od  --kind onedrive "${OAUTH[@]}" --opt api_url=$U:8091/v1.0 --opt token_url=$U:8091/oauth2/v2.0/token >/dev/null 2>&1
"$M" -q node add gd  --kind gdrive   "${OAUTH[@]}" --opt api_url=$U:8092 --opt token_url=$U:8092/token >/dev/null 2>&1
"$M" -q node add db  --kind dropbox  "${OAUTH[@]}" --opt api_url=$U:8093 --opt content_url=$U:8093 >/dev/null 2>&1
"$M" -q node add l   --kind local    --opt path=/opt/lab/cloud-local-$EXT >/dev/null 2>&1
"$M" -q node add badtok --kind dropbox --opt client_id=$CID --opt client_secret=wrong --opt refresh_token=wrong --opt api_url=$U:8093 --opt content_url=$U:8093 >/dev/null 2>&1
"$M" node list 2>&1 | grep -E "^ *(od|gd|db|l|badtok) " || "$M" node list

echo "===== node test ====="
for n in od gd db l; do "$M" node test $n; done

echo "===== full cycle (k=2 of 4), each cloud lost in turn ====="
head -c 24000000 /dev/urandom > /opt/lab/cloud-orig.bin
"$M" -q put /opt/lab/cloud-orig.bin /c.bin --nodes od,gd,db,l -k 2 2>/dev/null | tail -1
"$M" health --deep | grep "/c.bin"
for s in onedrive gdrive; do find /opt/lab/$s-data -type f -delete 2>/dev/null; done
"$M" health --deep | grep "/c.bin"
"$M" -q get /c.bin -o /opt/lab/cloud-back.bin 2>/dev/null
cmp -s /opt/lab/cloud-orig.bin /opt/lab/cloud-back.bin && echo "RESTORE IDENTICAL (OneDrive and Google Drive lost)" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | grep "/c.bin"
find /opt/lab/dropbox-data -type f -delete 2>/dev/null
"$M" -q get /c.bin -o /opt/lab/cloud-back2.bin 2>/dev/null
cmp -s /opt/lab/cloud-orig.bin /opt/lab/cloud-back2.bin && echo "RESTORE IDENTICAL after repair (Dropbox lost)" || echo "RESTORE MISMATCH after repair"
"$M" repair --deep | tail -1

echo "===== scan ====="
"$M" scan 2>&1 | tail -3

echo "===== refusals, and no secrets in messages ====="
out=$("$M" node test badtok 2>&1); echo "$out" | grep -q " ok " && echo "FAIL: wrong refresh token accepted" || echo "OK: wrong refresh token refused -> $(echo "$out" | grep -oE '[A-Za-z ]*(token|OAuth|auth)[^)]{0,60}' | head -1)"
all=$( { "$M" node test badtok; "$M" node list; "$M" health --deep; } 2>&1 )
echo "$all" | grep -qE "$CSEC|$RTOK|lab-access" && echo "FAIL: secret in output" || echo "OK: no secret in any message"
"$M" -q node remove badtok >/dev/null 2>&1

echo "===== through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
sleep 1
for n in od gd db; do "$M" node test $n; done
grep -v listening "$LOGF" | awk '{print $2, $3, $4}' | sort | uniq -c
"$M" -q get /c.bin -o /opt/lab/cloud-back3.bin 2>/dev/null
cmp -s /opt/lab/cloud-orig.bin /opt/lab/cloud-back3.bin && echo "RESTORE IDENTICAL through the proxy" || echo "RESTORE MISMATCH through the proxy"
systemctl stop mistarcs-socks
for n in od gd db; do "$M" node test $n >/dev/null 2>&1 && echo "FAIL: $n worked without the proxy" || echo "ok: $n refused without the proxy"; done

for s in onedrive gdrive dropbox; do
  systemctl stop mistarcs-$s
  echo "$s stand-in: $(grep -c . /opt/lab/logs/$s-mock.log) requests; secrets in its log: $(grep -cE "$CSEC|$RTOK" /opt/lab/logs/$s-mock.log)"
done
