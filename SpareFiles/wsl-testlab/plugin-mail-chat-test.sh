#!/usr/bin/env bash
# IMAP (TLS through the host) and Telegram (HTTP through the host) as plugins:
# data written by the built-in connectors is read by the plugins (no moving),
# full cycle, wrong password, the bot token never shows in messages, and the
# route through the logging SOCKS proxy. Telegram runs against a local stand-in
# for the Bot API (telegram-mock.py). Run it for both loaders:
#   bash plugin-mail-chat-test.sh <static binary> <dir with .wasm> wasm
#   bash plugin-mail-chat-test.sh <glibc binary>  <dir with .so>   so
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
LOGF=/opt/lab/logs/socks.log
TGLOG=/opt/lab/logs/telegram-mock.log
TOKEN=123456:LABtokenSECRETvalue_x
PRE=""; [ "$EXT" = so ] && PRE="lib"

# the Bot API stand-in
systemctl stop mistarcs-tg >/dev/null 2>&1; systemctl reset-failed mistarcs-tg >/dev/null 2>&1
rm -rf /opt/lab/tg-data; : > "$TGLOG"
systemd-run --unit=mistarcs-tg /usr/bin/python3 "$HERE/telegram-mock.py" 8081 /opt/lab/tg-data "$TOKEN" "$TGLOG" >/dev/null
sleep 1

# two installs, one home: the bare binary (built-ins) and the one with plugins
BARE=/opt/lab/mc-bare-$EXT; APP=/opt/lab/mc-app-$EXT
rm -rf "$BARE" "$APP"; mkdir -p "$BARE" "$APP/plugins"
# OLD: a binary from before the plugins (with built-in connectors), for the
# compatibility check; without it that check is skipped
[ -n "${OLD:-}" ] && cp "$OLD" "$BARE/mistarcs"
cp "$B" "$APP/mistarcs"
for n in imap telegram local; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"
export MISTARCS_HOME=/opt/lab/mc-home-$EXT MISTARCS_PASSWORD=labpass123456
rm -rf "$MISTARCS_HOME" /opt/lab/mc-local-$EXT
"$M" init >/dev/null

# an empty mail folder for this run
FOLDER="MistARCs-$EXT-$$"

echo "===== $EXT plugins (official) ====="
"$M" plugins list | tail -n +2 | grep -E "imap|telegram|local"
"$M" -q node add mail --kind imap     --opt host=localhost --opt user=mailuser --opt password=mailpass --opt folder="$FOLDER" >/dev/null 2>&1
"$M" -q node add tg   --kind telegram --opt api_url=http://127.0.0.1:8081 --opt token="$TOKEN" --opt chat_id=@lab >/dev/null 2>&1
"$M" -q node add l    --kind local    --opt path=/opt/lab/mc-local-$EXT >/dev/null 2>&1
"$M" -q node add badmail --kind imap  --opt host=localhost --opt user=mailuser --opt password=wrong >/dev/null 2>&1
"$M" -q node add badtg --kind telegram --opt api_url=http://127.0.0.1:8099 --opt token="$TOKEN" --opt chat_id=@lab >/dev/null 2>&1

echo "===== node test ====="
for n in mail tg l; do "$M" node test $n; done

echo "===== written by the built-ins, read by the plugins ====="
if [ -n "${OLD:-}" ]; then
  head -c 3000000 /dev/urandom > /opt/lab/mc-old.bin
  "$BARE/mistarcs" -q put /opt/lab/mc-old.bin /old.bin --nodes mail,tg,l -k 2 2>/dev/null | tail -1
  "$M" -q get /old.bin -o /opt/lab/mc-old-back.bin 2>/dev/null
  cmp -s /opt/lab/mc-old.bin /opt/lab/mc-old-back.bin && echo "COMPATIBLE: plugin restore of built-in data identical" || echo "MISMATCH"
  "$M" health --deep | sed -n 1p
else
  echo "(skipped: set OLD=<binary with the built-in connectors>)"
fi

echo "===== full cycle (k=2 of 3), Telegram data lost ====="
head -c 6000000 /dev/urandom > /opt/lab/mc-orig.bin
"$M" -q put /opt/lab/mc-orig.bin /m.bin --nodes mail,tg,l -k 2 2>/dev/null | tail -1
find /opt/lab/tg-data -type f -delete
"$M" health --deep | sed -n 1p
"$M" -q get /m.bin -o /opt/lab/mc-back.bin 2>/dev/null
cmp -s /opt/lab/mc-orig.bin /opt/lab/mc-back.bin && echo "RESTORE IDENTICAL (Telegram lost)" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | sed -n 1p
"$M" -q get /m.bin -o /opt/lab/mc-back2.bin 2>/dev/null
cmp -s /opt/lab/mc-orig.bin /opt/lab/mc-back2.bin && echo "RESTORE IDENTICAL after repair" || echo "RESTORE MISMATCH after repair"

echo "===== refusals, and the token never shows ====="
out=$("$M" node test badmail 2>&1); echo "$out" | grep -q " ok " && echo "FAIL: wrong IMAP password accepted" || echo "OK: $(echo "$out" | grep -oE 'IMAP login failed' | sed -n 1p)"
out=$("$M" node test badtg 2>&1); echo "$out" | grep -q " ok " && echo "FAIL" || echo "OK: unreachable Bot API refused"
all=$( { "$M" node test badtg; "$M" node list; "$M" health --deep; } 2>&1 )
echo "$all" | grep -qF "${TOKEN#*:}" && echo "FAIL: token in output" || echo "OK: token not in any message"
"$M" -q node remove badmail >/dev/null 2>&1; "$M" -q node remove badtg >/dev/null 2>&1

echo "===== through the logging SOCKS proxy ====="
printf '\n[proxy]\nsocks5 = "127.0.0.1:1080"\nstream_isolation = true\n' >> "$MISTARCS_HOME/config.toml"
: > "$LOGF"
systemctl stop mistarcs-socks >/dev/null 2>&1; systemctl reset-failed mistarcs-socks >/dev/null 2>&1
systemd-run --unit=mistarcs-socks /usr/bin/python3 "${SOCKS_LOGGER:-$HERE/socks-logger.py}" 1080 "$LOGF" >/dev/null
sleep 1
"$M" node list 2>&1 | grep WARNING || echo "(no proxy warning: everything is routed)"
"$M" node test mail; "$M" node test tg
grep -v listening "$LOGF" | awk '{print $2, $3, $4}' | sort | uniq -c
"$M" -q get /m.bin -o /opt/lab/mc-back3.bin 2>/dev/null
cmp -s /opt/lab/mc-orig.bin /opt/lab/mc-back3.bin && echo "RESTORE IDENTICAL through the proxy" || echo "RESTORE MISMATCH through the proxy"
systemctl stop mistarcs-socks
"$M" node test mail >/dev/null 2>&1 && echo "FAIL: imap worked without the proxy" || echo "ok: imap refused without the proxy"
"$M" node test tg   >/dev/null 2>&1 && echo "FAIL: telegram worked without the proxy" || echo "ok: telegram refused without the proxy"
systemctl stop mistarcs-tg
echo "Bot API stand-in saw: $(grep -c . "$TGLOG") requests, $(grep -c 'token_in_body=True' "$TGLOG") with the token in the body"
