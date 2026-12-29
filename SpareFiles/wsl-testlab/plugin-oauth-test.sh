#!/usr/bin/env bash
# `mistarcs oauth` against the stand-ins: Google (device code; with --browser
# code + PKCE and a redirect to a listener on 127.0.0.1), Microsoft (device
# code), Dropbox (pasted code).
# The script plays the browser. Then a node works with the stored token
# (secrets.env is loaded at start), no token shows in any output, a refused
# sign-in stores nothing, and with a proxy configured the sign-in goes
# through it.
#   bash plugin-oauth-test.sh <binary> <dir with the plugins> <wasm|so>
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
PRE=""; [ "$EXT" = so ] && PRE="lib"
CID=lab-client; CSEC=lab-secret-value; RTOK=lab-refresh-token-value
D=/opt/lab/oauth-$EXT; LOGF=/opt/lab/logs/socks.log
declare -A PORT=([onedrive]=8091 [gdrive]=8092 [dropbox]=8093)
for s in onedrive gdrive dropbox; do
  secret=$CSEC; [ $s = onedrive ] && secret=-   # Microsoft: a public client, no secret
  systemctl stop mistarcs-$s >/dev/null 2>&1; systemctl reset-failed mistarcs-$s >/dev/null 2>&1
  rm -rf $D-$s; : > /opt/lab/logs/$s-mock.log
  systemd-run --unit=mistarcs-$s /usr/bin/python3 "$HERE/$s-mock.py" ${PORT[$s]} $D-$s $CID $secret $RTOK /opt/lab/logs/$s-mock.log >/dev/null
done
sleep 1
APP=$D-app; rm -rf "$APP"; mkdir -p "$APP/plugins"; cp "$B" "$APP/mistarcs"
for n in gdrive onedrive dropbox; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"; U=http://127.0.0.1
export MISTARCS_HOME=$D-home MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME"; "$M" init >/dev/null
SECRETS=$MISTARCS_HOME/secrets.env
wait_line() { for _ in $(seq 100); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
has() { grep -qx "$1=$2" "$SECRETS" 2>/dev/null && echo yes || echo NO; }

echo "===== Google: device code ====="
MISTARCS_OAUTH_CLIENT_SECRET=$CSEC "$M" oauth google --client-id $CID --no-browser --prefix MISTARCS_GD0 --auth-url $U:8092/device/code --token-url $U:8092/token > $D-gd.out 2>&1 &
pid=$!; wait_line $D-gd.out "enter the code"
line=$(grep -m1 "enter the code" $D-gd.out); curl -s -o /dev/null "$(echo "$line" | grep -oE 'http[^ ]+')?code=$(echo "$line" | awk '{print $NF}')"; wait $pid; echo "exit $?"
echo "token stored: $(has MISTARCS_GD0_REFRESH_TOKEN $RTOK), secret stored: $(has MISTARCS_GD0_CLIENT_SECRET $CSEC)"

echo "===== Google --browser: code + PKCE, redirect to 127.0.0.1 ====="
MISTARCS_OAUTH_CLIENT_SECRET=$CSEC "$M" oauth google --browser --client-id $CID --no-browser --auth-url $U:8092/auth --token-url $U:8092/token > $D-g.out 2>&1 &
pid=$!; wait_line $D-g.out "^http" && curl -s -L -o $D-g.page "$(grep -m1 '^http' $D-g.out)"; wait $pid; echo "exit $?"
echo "browser page: $(sed 's/<[^>]*>//g' $D-g.page)"
echo "token stored: $(has MISTARCS_GDRIVE_REFRESH_TOKEN $RTOK), secret stored: $(has MISTARCS_GDRIVE_CLIENT_SECRET $CSEC)"
grep -v '^http' $D-g.out | sed 's/^/  /'
"$M" -q node add gd --kind gdrive --opt client_id=$CID --opt client_secret=env:MISTARCS_GDRIVE_CLIENT_SECRET --opt refresh_token=env:MISTARCS_GDRIVE_REFRESH_TOKEN --opt api_url=$U:8092 --opt token_url=$U:8092/token >/dev/null 2>&1
"$M" node test gd

echo "===== Microsoft: device code ====="
"$M" oauth onedrive --client-id $CID --no-browser --auth-url $U:8091/common/oauth2/v2.0/devicecode --token-url $U:8091/common/oauth2/v2.0/token > $D-o.out 2>&1 &
pid=$!; wait_line $D-o.out "enter the code"
line=$(grep -m1 "enter the code" $D-o.out); url=$(echo "$line" | grep -oE 'http[^ ]+'); code=$(echo "$line" | awk '{print $NF}')
sleep 1.5; curl -s -o /dev/null "$url?code=$code"; wait $pid; echo "exit $?"
echo "token stored: $(grep -c '^MISTARCS_ONEDRIVE_REFRESH_TOKEN=M\.C' $SECRETS) (a new one from the device flow), no secret stored: $(grep -c ONEDRIVE_CLIENT_SECRET $SECRETS)"
grep -v "enter the code" $D-o.out | sed 's/^/  /'
"$M" -q node add od --kind onedrive --opt client_id=$CID --opt refresh_token=env:MISTARCS_ONEDRIVE_REFRESH_TOKEN --opt api_url=$U:8091/v1.0 --opt token_url=$U:8091/common/oauth2/v2.0/token >/dev/null 2>&1
"$M" node test od

echo "===== Dropbox: code pasted into the terminal ====="
code=$(curl -s "$U:8093/oauth2/authorize?client_id=$CID&response_type=code&token_access_type=offline")
echo "$code" | MISTARCS_OAUTH_CLIENT_SECRET=$CSEC "$M" oauth dropbox --client-id $CID --no-browser --auth-url $U:8093/oauth2/authorize --token-url $U:8093/oauth2/token > $D-d.out 2>&1; echo "exit $?"
echo "token stored: $(has MISTARCS_DROPBOX_REFRESH_TOKEN $RTOK)"
"$M" -q node add db --kind dropbox --opt client_id=$CID --opt client_secret=env:MISTARCS_DROPBOX_CLIENT_SECRET --opt refresh_token=env:MISTARCS_DROPBOX_REFRESH_TOKEN --opt api_url=$U:8093 --opt content_url=$U:8093 >/dev/null 2>&1
"$M" node test db

echo "===== refusals and secrecy ====="
cp $SECRETS $D-before
echo "wrong-code" | MISTARCS_OAUTH_CLIENT_SECRET=$CSEC "$M" oauth dropbox --client-id $CID --no-browser --auth-url $U:8093/oauth2/authorize --token-url $U:8093/oauth2/token --prefix MISTARCS_DB2 > $D-x.out 2>&1
echo "wrong code: exit $?, $(tail -1 $D-x.out | cut -c1-90); nothing stored: $(cmp -s $SECRETS $D-before && echo yes || echo NO)"
cat $D-gd.out $D-g.out $D-o.out $D-d.out $D-x.out | grep -qE "$RTOK|$CSEC|M\.C[A-Za-z0-9_-]{20}" && echo "FAIL: a secret in the output" || echo "OK: no token or secret in any output"
[ "$(stat -c %a $SECRETS)" = 600 ] && echo "OK: secrets.env is owner-only (600)" || echo "FAIL: secrets.env mode $(stat -c %a $SECRETS)"

echo "===== through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "$HERE/socks-logger.py" 1080 "$LOGF" >/dev/null; sleep 1
"$M" oauth onedrive --client-id $CID --no-browser --prefix MISTARCS_OD2 --auth-url $U:8091/common/oauth2/v2.0/devicecode --token-url $U:8091/common/oauth2/v2.0/token > $D-p.out 2>&1 &
pid=$!; wait_line $D-p.out "enter the code"
line=$(grep -m1 "enter the code" $D-p.out); sleep 1.5; curl -s -o /dev/null "$(echo "$line" | grep -oE 'http[^ ]+')?code=$(echo "$line" | awk '{print $NF}')"; wait $pid; echo "exit $?"
grep -v listening "$LOGF" | awk '{print $3, $4}' | sort | uniq -c
systemctl stop mistarcs-socks
"$M" oauth onedrive --client-id $CID --no-browser --prefix MISTARCS_OD3 --auth-url $U:8091/common/oauth2/v2.0/devicecode --token-url $U:8091/common/oauth2/v2.0/token > $D-q.out 2>&1
echo "proxy down: exit $?, $(tail -1 $D-q.out | cut -c1-100)"
for s in onedrive gdrive dropbox; do systemctl stop mistarcs-$s; done
