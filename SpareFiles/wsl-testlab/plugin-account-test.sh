#!/usr/bin/env bash
# `mistarcs account` against the stand-ins and the lab's Dovecot: the
# assistant asks what the plugin's manifest describes, signs in (Google and
# Microsoft by device code, Dropbox by a pasted code), tests the node and
# keeps the credentials encrypted in secrets.vault (config.toml holds only
# vault: references). IMAP with STARTTLS and unencrypted on port 143. A failed
# test saves nothing; a wrong master password stops before any question;
# reauth renews a sign-in; remove deletes the node and its secrets.
# The script answers the questions on stdin and plays the browser.
#   bash plugin-account-test.sh <binary> <dir with the plugins> <wasm|so>
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
PRE=""; [ "$EXT" = so ] && PRE="lib"
CID=lab-client; CSEC=lab-secret-value; RTOK=lab-refresh-token-value
D=/opt/lab/account-$EXT
declare -A PORT=([onedrive]=8091 [gdrive]=8092 [dropbox]=8093)
for s in onedrive gdrive dropbox; do
  secret=$CSEC; [ $s = onedrive ] && secret=-
  systemctl stop mistarcs-$s >/dev/null 2>&1; systemctl reset-failed mistarcs-$s >/dev/null 2>&1
  rm -rf $D-$s; : > /opt/lab/logs/$s-mock.log
  systemd-run --unit=mistarcs-$s /usr/bin/python3 "$HERE/$s-mock.py" ${PORT[$s]} $D-$s $CID $secret $RTOK /opt/lab/logs/$s-mock.log >/dev/null
done
sleep 1
APP=$D-app; rm -rf "$APP"; mkdir -p "$APP/plugins"; cp "$B" "$APP/mistarcs"
for n in gdrive onedrive dropbox imap; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"; U=http://127.0.0.1
export MISTARCS_HOME=$D-home MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME"; "$M" init >/dev/null
CFG=$MISTARCS_HOME/config.toml; SV=$MISTARCS_HOME/secrets.vault
wait_line() { for _ in $(seq 100); do grep -qE "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
approve() {  # $1 output file: open the address with the code, as a user would
  wait_line "$1" "enter the code" || { echo "no sign-in address"; return; }
  local line; line=$(grep -m1 "enter the code" "$1")
  curl -s -o /dev/null "$(echo "$line" | grep -oE 'http[^ ]+')?code=$(echo "$line" | awk '{print $NF}')"
}
opt() { awk -v n="[nodes.$1]" -v k="$2" '$0==n{f=1;next} /^\[/{f=0} f&&$1==k{print $3}' "$CFG" | tr -d '"'; }

echo "===== gdrive: client id and secret asked, device code ====="
printf '%s\n%s\nn\n' $CID $CSEC | "$M" account add gdrive --name gd --no-browser --auth-url $U:8092/device/code \
  --opt api_url=$U:8092 --opt token_url=$U:8092/token > $D-gd.out 2>&1 &
pid=$!; approve $D-gd.out; wait $pid; echo "exit $?"
grep -vE "enter the code" $D-gd.out | sed 's/^/  /'
echo "config: client_id=$(opt gd client_id) client_secret=$(opt gd client_secret) refresh_token=$(opt gd refresh_token)"
"$M" account test gd

echo "===== onedrive: public client, device code, stored as videos ====="
printf '%s\ny\n' $CID | "$M" account add onedrive --name od --no-browser --auth-url $U:8091/common/oauth2/v2.0/devicecode \
  --opt api_url=$U:8091/v1.0 --opt token_url=$U:8091/common/oauth2/v2.0/token > $D-od.out 2>&1 &
pid=$!; approve $D-od.out; wait $pid; echo "exit $?"
echo "config: transform=$(opt od transform) client_secret=$(opt od client_secret) refresh_token=$(opt od refresh_token)"
"$M" account test od

echo "===== dropbox: code pasted ====="
code=$(curl -s "$U:8093/oauth2/authorize?client_id=$CID&response_type=code&token_access_type=offline")
printf '%s\n%s\n%s\nn\n' $CID $CSEC "$code" | "$M" account add dropbox --name db --no-browser \
  --auth-url $U:8093/oauth2/authorize --token-url $U:8093/oauth2/token --opt api_url=$U:8093 --opt content_url=$U:8093 > $D-db.out 2>&1
echo "exit $?"; grep -E "saved|ok \(" $D-db.out | sed 's/^/  /'

echo "===== imap: name asked, STARTTLS on 143 ====="
printf 'mail-st\nlocalhost\nstarttls\n\nmailuser\nmailpass\nn\n' | "$M" account add imap > $D-st.out 2>&1; echo "exit $?"
sed 's/^/  /' $D-st.out
echo "config: tls=$(opt mail-st tls) port=$(opt mail-st port) password=$(opt mail-st password)"

echo "===== imap: unencrypted on 143 ====="
printf 'mail-plain\nlocalhost\nnone\n\nmailuser\nmailpass\nn\n' | "$M" account add imap > $D-pl.out 2>&1; echo "exit $?, $(grep -E 'saved' $D-pl.out)"

echo "===== refusals ====="
cp "$CFG" $D-cfg.before; cp "$SV" $D-sv.before
printf 'mail-bad\nlocalhost\nstarttls\n\nmailuser\nwrong\nn\n' | "$M" account add imap > $D-bad.out 2>&1
echo "wrong IMAP password: exit $?, $(tail -1 $D-bad.out | cut -c1-110)"
cmp -s "$CFG" $D-cfg.before && cmp -s "$SV" $D-sv.before && echo "OK: nothing saved" || echo "FAIL: something was saved"
printf 'mail-x\n' | MISTARCS_PASSWORD=wrong-password "$M" account add imap > $D-pw.out 2>&1
echo "wrong master password: exit $?, asked nothing: $(grep -c 'IMAP server' $D-pw.out | sed 's/^0$/yes/'), $(tail -1 $D-pw.out | cut -c1-80)"
printf 'gd\n' | "$M" account add imap > $D-dup.out 2>&1; echo "existing name: exit $?, $(tail -1 $D-dup.out)"
"$M" account add smb > $D-miss.out 2>&1; echo "no plugin: exit $?, $(head -1 $D-miss.out | cut -c1-90)"

echo "===== secrecy ====="
cat $D-*.out "$CFG" | grep -qE "$RTOK|$CSEC|mailpass|M\.C[A-Za-z0-9_-]{20}" && echo "FAIL: a secret in config.toml or an output" || echo "OK: no secret in config.toml or any output"
grep -qaE "$RTOK|$CSEC|mailpass" "$SV" && echo "FAIL: secrets.vault readable" || echo "OK: secrets.vault encrypted ($(stat -c %s "$SV") bytes, mode $(stat -c %a "$SV"))"
[ -e "$MISTARCS_HOME/secrets.env" ] && echo "FAIL: secrets.env written" || echo "OK: no secrets.env"

echo "===== list, all nodes ====="
"$M" account list
"$M" node test

echo "===== reauth gd (device code again) ====="
"$M" account reauth gd --no-browser --auth-url $U:8092/device/code > $D-re.out 2>&1 &
pid=$!; approve $D-re.out; wait $pid; echo "exit $?, $(tail -1 $D-re.out)"
"$M" account test gd

echo "===== remove od ====="
before=$(stat -c %s "$SV")
"$M" account remove od; echo "exit $?, secrets.vault $before -> $(stat -c %s "$SV") bytes, node left: $(grep -c '^\[nodes.od\]' "$CFG")"

echo "===== secrets.vault lost ====="
mv "$SV" $D-sv.saved
"$M" account test gd 2>&1 | tail -1 | cut -c1-140
mv $D-sv.saved "$SV"
for s in onedrive gdrive dropbox; do systemctl stop mistarcs-$s; done
