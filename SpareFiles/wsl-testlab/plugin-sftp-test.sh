#!/usr/bin/env bash
# SFTP as a plugin (russh inside the plugin, TCP from the host, host API 1.2
# read_timeout; as WASM built for wasm32-wasip1 with the host's WASI subset):
# password and key login (encrypted key, read by the host), data written by
# the built-in restored by the plugin, full cycle, host key pinning, the route
# through the logging SOCKS proxy. For both loaders:
#   bash plugin-sftp-test.sh <static binary> <dir with storage_sftp.wasm + storage_local.wasm> wasm
#   bash plugin-sftp-test.sh <glibc binary>  <dir with .so>   so
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log
PRE=""; [ "$EXT" = so ] && PRE="lib"
HOSTKEY=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
SSHDIR=/home/sftpuser/.ssh

# a key with a passphrase for the test user
KEY=/opt/lab/sftp-key-$EXT
rm -f "$KEY" "$KEY.pub"; ssh-keygen -q -t ed25519 -N keypass123 -C mistarcs-lab -f "$KEY"
mkdir -p "$SSHDIR"; cat "$KEY.pub" >> "$SSHDIR/authorized_keys"
chown -R sftpuser:sftpuser "$SSHDIR"; chmod 700 "$SSHDIR"; chmod 600 "$SSHDIR/authorized_keys"
rm -rf /home/sftpuser/mc-$EXT /home/sftpuser/mc-key-$EXT

BARE=/opt/lab/sftp-bare-$EXT; APP=/opt/lab/sftp-app-$EXT
rm -rf "$BARE" "$APP"; mkdir -p "$BARE" "$APP/plugins"
# OLD: a binary from before the plugins (with built-in connectors), for the
# compatibility check; without it that check is skipped
[ -n "${OLD:-}" ] && cp "$OLD" "$BARE/mistarcs"
cp "$B" "$APP/mistarcs"
for n in sftp local; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"
export MISTARCS_HOME=/opt/lab/sftp-home-$EXT MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME" /opt/lab/sftp-local-$EXT
"$M" init >/dev/null
COMMON=(--opt host=127.0.0.1 --opt port=2222 --opt user=sftpuser)

echo "===== $EXT plugins (official) ====="
"$M" plugins list | tail -n +2 | grep -E "sftp|local"
"$M" -q node add pw  --kind sftp "${COMMON[@]}" --opt password=sftppass --opt host_key="$HOSTKEY" --opt root=mc-$EXT >/dev/null 2>&1
"$M" -q node add key --kind sftp "${COMMON[@]}" --opt key_file="$KEY" --opt key_passphrase=keypass123 --opt host_key="$HOSTKEY" --opt root=mc-key-$EXT >/dev/null 2>&1
"$M" -q node add l   --kind local --opt path=/opt/lab/sftp-local-$EXT >/dev/null 2>&1
"$M" -q node add badhost --kind sftp "${COMMON[@]}" --opt password=sftppass --opt host_key="SHA256:AAAAC3NzaC1lZDI1NTE5AAAAIBadBadBadBadBadBadBad" >/dev/null 2>&1
"$M" -q node add badpw   --kind sftp "${COMMON[@]}" --opt password=wrong --opt host_key="$HOSTKEY" >/dev/null 2>&1

echo "===== node test: password login, encrypted key login ====="
for n in pw key l; do "$M" node test $n; done

echo "===== written by the built-in, read by the plugin ====="
if [ -n "${OLD:-}" ]; then
  head -c 3000000 /dev/urandom > /opt/lab/sftp-old.bin
  "$BARE/mistarcs" -q put /opt/lab/sftp-old.bin /old.bin --nodes pw,key,l -k 2 2>/dev/null | tail -1
  "$M" -q get /old.bin -o /opt/lab/sftp-old-back.bin 2>/dev/null
  cmp -s /opt/lab/sftp-old.bin /opt/lab/sftp-old-back.bin && echo "COMPATIBLE: plugin restore of built-in data identical" || echo "MISMATCH"
  "$M" health --deep | sed -n 1p
else
  echo "(skipped: set OLD=<binary with the built-in connectors>)"
fi

echo "===== full cycle (k=2 of 3), the password node's data lost ====="
head -c 12000000 /dev/urandom > /opt/lab/sftp-orig.bin
"$M" -q put /opt/lab/sftp-orig.bin /s.bin --nodes pw,key,l -k 2 2>/dev/null | tail -1
find /home/sftpuser/mc-$EXT -type f -delete
"$M" health --deep | grep "/s.bin"
"$M" -q get /s.bin -o /opt/lab/sftp-back.bin 2>/dev/null
cmp -s /opt/lab/sftp-orig.bin /opt/lab/sftp-back.bin && echo "RESTORE IDENTICAL (password node lost)" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | grep "/s.bin"

echo "===== throughput: 40 MB, built-in vs plugin (k=2 of 3) ====="
head -c 40000000 /dev/urandom > /opt/lab/sftp-big.bin
for who in ${OLD:+built-in} plugin; do
  bin="$M"; [ "$who" = built-in ] && bin="$BARE/mistarcs"
  t0=$(date +%s.%N); "$bin" -q put /opt/lab/sftp-big.bin /big-$who.bin --nodes pw,key,l -k 2 >/dev/null 2>&1; t1=$(date +%s.%N)
  "$bin" -q get /big-$who.bin -o /opt/lab/sftp-big-back.bin >/dev/null 2>&1; t2=$(date +%s.%N)
  cmp -s /opt/lab/sftp-big.bin /opt/lab/sftp-big-back.bin && ok=identical || ok=MISMATCH
  echo "$who: put $(echo "$t1 - $t0" | bc | cut -c1-5) s, get $(echo "$t2 - $t1" | bc | cut -c1-5) s, $ok"
done

echo "===== refusals ====="
out=$("$M" node test badhost 2>&1); echo "$out" | grep -q " ok " && echo "FAIL: wrong host key accepted" || echo "OK: wrong host key refused -> $(echo "$out" | grep -oE 'host key[^)]*|SSH connection[^)]*' | head -1)"
out=$("$M" node test badpw 2>&1); echo "$out" | grep -q " ok " && echo "FAIL: wrong password accepted" || echo "OK: wrong password refused -> $(echo "$out" | grep -oE 'authentication[^)]*' | head -1)"
all=$( { "$M" node test key; "$M" node list; } 2>&1 ); echo "$all" | grep -q "keypass123\|BEGIN OPENSSH" && echo "FAIL: key material in output" || echo "OK: no key material in output"
"$M" -q node remove badhost >/dev/null 2>&1; "$M" -q node remove badpw >/dev/null 2>&1

echo "===== through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
sleep 1
"$M" node list 2>&1 | grep WARNING || echo "(no proxy warning: everything is routed)"
"$M" node test pw; "$M" node test key
grep -v listening "$LOGF" | awk '{print $2, $3, $4}' | sort | uniq -c
"$M" -q get /s.bin -o /opt/lab/sftp-back2.bin 2>/dev/null
cmp -s /opt/lab/sftp-orig.bin /opt/lab/sftp-back2.bin && echo "RESTORE IDENTICAL through the proxy" || echo "RESTORE MISMATCH through the proxy"
systemctl stop mistarcs-socks
"$M" node test pw >/dev/null 2>&1 && echo "FAIL: sftp worked without the proxy" || echo "ok: sftp refused without the proxy"

# remove the test key again
sed -i "/mistarcs-lab$/d" "$SSHDIR/authorized_keys"
