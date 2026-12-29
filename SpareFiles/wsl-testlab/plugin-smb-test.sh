#!/usr/bin/env bash
# SMB plugin against the lab's Samba (SMB3 only, signing mandatory, encryption
# offered; share `secure` requires encryption), port 1445:
# node tests in every mode, what goes over the wire (relay), a full cycle with
# loss and repair, the remote database (listing), refusals, the account
# assistant, and the SOCKS proxy.
#   bash plugin-smb-test.sh <binary> <dir with the plugins> <wasm|so>
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
PRE=""; [ "$EXT" = so ] && PRE="lib"
D=/opt/lab/smb-$EXT; LOGF=/opt/lab/logs/socks.log; WIRE=/opt/lab/logs/smb-wire.log
APP=$D-app; rm -rf "$APP" $D-disk; mkdir -p "$APP/plugins" $D-disk; cp "$B" "$APP/mistarcs"
for n in smb local; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"
export MISTARCS_HOME=$D-home MISTARCS_PASSWORD=labpass123456 MISTARCS_CODEWORD=labcodeword123
rm -rf "$MISTARCS_HOME"; "$M" init >/dev/null
find /opt/lab/smb-data /opt/lab/smb-secure -mindepth 1 -delete
O=(--opt host=127.0.0.1 --opt port=1445 --opt user=smbuser --opt password=smbpass)
add() { "$M" -q node add "$@" >/dev/null || echo "node add $1 refused"; }
add s1   --kind smb "${O[@]}" --opt share=mistarcs --opt root=n1 --opt encrypt=auto
add s2   --kind smb "${O[@]}" --opt share=mistarcs --opt root=a/b/n2
add sig  --kind smb "${O[@]}" --opt share=mistarcs --opt root=sig
add sec  --kind smb "${O[@]}" --opt share=secure   --opt root=n3
add req  --kind smb "${O[@]}" --opt share=mistarcs --opt root=req --opt encrypt=required
add disk --kind local --opt path=$D-disk

echo "===== node test ====="
"$M" node test
echo "===== how each node connects (plugin's own report) ====="
for n in s1 s2 sig sec req; do
  echo "$n: $(MISTARCS_PLUGIN_DEBUG=1 "$M" node test $n 2>&1 | grep -o 'SMB 3.1.1, .*' | head -1)"
done

echo "===== on the wire (relay on 1446) ====="
systemctl stop mistarcs-smbsniff >/dev/null 2>&1; systemctl reset-failed mistarcs-smbsniff >/dev/null 2>&1
systemd-run --unit=mistarcs-smbsniff /usr/bin/python3 "$HERE/smb-sniff.py" 1446 1445 $WIRE mistarcs >/dev/null; sleep 1
W=(--opt host=127.0.0.1 --opt port=1446 --opt user=smbuser --opt password=smbpass --opt share=mistarcs --opt root=wire)
for mode in auto default; do
  : > $WIRE
  extra=(); [ $mode = auto ] && extra=(--opt encrypt=auto)
  add w-$mode --kind smb "${W[@]}" "${extra[@]}"
  "$M" node test w-$mode >/dev/null 2>&1 || echo "node test w-$mode failed"
  # after the two SESSION_SETUP rounds (cmd=1): what the client sent
  after=$(awk '/c2s FE cmd=1/{n++} n>=2 && /^c2s/{print}' $WIRE | grep -v "cmd=1" | sort | uniq -c | tr '\n' ';')
  echo "encrypt=$mode: client frames after sign-in: $after share name in the clear: $(grep -c plaintext-share-name $WIRE)"
  "$M" -q node remove w-$mode --force >/dev/null 2>&1
done
systemctl stop mistarcs-smbsniff

echo "===== full cycle: k=3 of 5, two SMB nodes lost ====="
head -c 6000000 /dev/urandom > $D-in.bin
"$M" -q put $D-in.bin /x.bin --nodes s1,s2,sig,sec,disk -k 3 >/dev/null && echo "put ok"
echo "files on the share: n1=$(ls /opt/lab/smb-data/n1 | wc -l) a/b/n2=$(ls /opt/lab/smb-data/a/b/n2 | wc -l) sig=$(ls /opt/lab/smb-data/sig | wc -l) secure/n3=$(ls /opt/lab/smb-secure/n3 | wc -l)"
"$M" -q get /x.bin -o $D-out1.bin && cmp -s $D-in.bin $D-out1.bin && echo "OK: read back identical" || echo "FAIL: read back"
find /opt/lab/smb-data/n1 /opt/lab/smb-data/a/b/n2 -type f -delete
"$M" -q get /x.bin -o $D-out2.bin && cmp -s $D-in.bin $D-out2.bin && echo "OK: identical with s1 and s2 lost" || echo "FAIL: with loss"
"$M" repair 2>&1 | tail -1
"$M" health --deep 2>&1 | grep "/x.bin"

echo "===== remote database (found by listing the SMB nodes) ====="
sed -i '/^\[db\]/a nodes = ["s1", "s2", "sig", "sec"]\nn = 4\nk = 2' "$MISTARCS_HOME/config.toml"
"$M" db push 2>&1 | tail -1
"$M" db status 2>&1 | head -3

echo "===== refusals ====="
add badpw   --kind smb --opt host=127.0.0.1 --opt port=1445 --opt user=smbuser --opt password=wrong --opt share=mistarcs
add baduser --kind smb --opt host=127.0.0.1 --opt port=1445 --opt user=nobody  --opt password=x     --opt share=mistarcs
add badshare --kind smb "${O[@]}" --opt share=nosuch
for n in badpw baduser badshare; do echo "$n: $("$M" node test $n 2>&1 | grep -oE '(logon failure|share not found|access denied)[^)]*\)' | head -1)"; "$M" -q node remove $n --force >/dev/null 2>&1; done
"$M" -q node add x --kind smb "${O[@]}" --opt share='a\b' 2>&1 | tail -1 | cut -c1-110
"$M" -q node add x --kind smb "${O[@]}" --opt share=mistarcs --opt root=../up 2>&1 | tail -1 | cut -c1-110

echo "===== account assistant ====="
printf 'smbacc\n127.0.0.1\nmistarcs\nsmbuser\nsmbpass\nn\n' | "$M" account add smb --opt port=1445 --opt root=acc > $D-acc.out 2>&1
echo "exit $?, $(grep -E 'saved' $D-acc.out | cut -c1-80), password: $(awk '/^\[nodes.smbacc\]/{f=1;next} /^\[/{f=0} f&&$1=="password"{print $3}' "$MISTARCS_HOME/config.toml")"
{ awk '/^\[nodes.smbacc\]/{f=1;next} /^\[/{f=0} f' "$MISTARCS_HOME/config.toml"; cat $D-acc.out; } | grep -q smbpass && echo "FAIL: password in the clear" || echo "OK: password only in the vault"

echo "===== through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "$HERE/socks-logger.py" 1080 "$LOGF" >/dev/null; sleep 1
"$M" node test s1 2>&1 | tail -1
grep -v listening "$LOGF" | awk '{print $3, $4}' | sort | uniq -c
systemctl stop mistarcs-socks
"$M" node test s1 2>&1 | grep -q " ok " && echo "FAIL: worked without the proxy" || echo "OK: refused with the proxy down"
