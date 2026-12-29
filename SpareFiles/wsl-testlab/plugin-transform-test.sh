#!/usr/bin/env bash
# The video transform in the real pipeline: nodes with `transform = "video"`
# store every fragment as <key>.avi (a video whose picture and sound carry the
# encrypted fragment). Local, S3, SFTP and the stand-ins for Telegram, Google
# Drive, Dropbox and OneDrive. Checks: the stored objects are videos, restore
# byte-identical, loss + repair, switching the transform off and on with data
# already stored, the remote database (found by listing). For both loaders:
#   bash plugin-transform-test.sh <static binary> <dir with .wasm> wasm
#   bash plugin-transform-test.sh <glibc binary>  <dir with .so>   so
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
HERE=$(dirname "$(readlink -f "$0")")
PRE=""; [ "$EXT" = so ] && PRE="lib"
CID=lab-client; CSEC=lab-secret-value; RTOK=lab-refresh-token-value; TOKEN=123456:LABtokenSECRETvalue_x
HOSTKEY=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')
D=/opt/lab/tf-$EXT

# stand-ins for the cloud services and Telegram
declare -A PORT=([onedrive]=8091 [gdrive]=8092 [dropbox]=8093)
for s in onedrive gdrive dropbox; do
  systemctl stop mistarcs-$s >/dev/null 2>&1; systemctl reset-failed mistarcs-$s >/dev/null 2>&1
  rm -rf $D-$s; : > /opt/lab/logs/$s-mock.log
  systemd-run --unit=mistarcs-$s /usr/bin/python3 "$HERE/$s-mock.py" ${PORT[$s]} $D-$s $CID $CSEC $RTOK /opt/lab/logs/$s-mock.log >/dev/null
done
systemctl stop mistarcs-tg >/dev/null 2>&1; systemctl reset-failed mistarcs-tg >/dev/null 2>&1
rm -rf $D-tg; : > /opt/lab/logs/telegram-mock.log
systemd-run --unit=mistarcs-tg /usr/bin/python3 "$HERE/telegram-mock.py" 8081 $D-tg "$TOKEN" /opt/lab/logs/telegram-mock.log >/dev/null
sleep 1

APP=$D-app; rm -rf "$APP" $D-local /home/sftpuser/tf-$EXT /opt/lab/s3-data/mistarcs/tf-$EXT; mkdir -p "$APP/plugins"
cp "$B" "$APP/mistarcs"
for n in local s3 sftp telegram gdrive dropbox onedrive; do cp "$P/${PRE}storage_$n.$EXT" "$APP/plugins/"; done
M="$APP/mistarcs"
export MISTARCS_HOME=$D-home MISTARCS_PASSWORD=labpass123456 MISTARCS_RTOK=$RTOK MISTARCS_CSEC=$CSEC MISTARCS_DEV_ALLOW_ANY_STORAGE=1 MISTARCS_CODEWORD=labcodeword123
rm -rf "$MISTARCS_HOME"; "$M" init >/dev/null
U="http://127.0.0.1"; OAUTH=(--opt client_id=$CID --opt client_secret=env:MISTARCS_CSEC --opt refresh_token=env:MISTARCS_RTOK)
add() { # name, transform, kind + options
  local name=$1 tf=$2; shift 2
  "$M" -q node add "$name" "$@" --opt transform=$tf >/dev/null 2>&1 || echo "node add $name failed: $("$M" node add "$name" "$@" --opt transform=$tf 2>&1 | tail -1)"
}
nodes() { # all nodes with the given transform
  add l   $1 --kind local    --opt path=$D-local
  add s3  $1 --kind s3       --opt bucket=mistarcs --opt region=us-east-1 --opt endpoint=$U:9000 --opt root=/tf-$EXT/ --opt access_key_id=MISTARCSKEY --opt secret_access_key=MISTARCSSECRET0123
  add sf  $1 --kind sftp     --opt host=127.0.0.1 --opt port=2222 --opt user=sftpuser --opt password=sftppass --opt host_key="$HOSTKEY" --opt root=tf-$EXT
  add tg  $1 --kind telegram --opt api_url=$U:8081 --opt token="$TOKEN" --opt chat_id=@lab
  add gd  $1 --kind gdrive   "${OAUTH[@]}" --opt api_url=$U:8092 --opt token_url=$U:8092/token
  add db  $1 --kind dropbox  "${OAUTH[@]}" --opt api_url=$U:8093 --opt content_url=$U:8093
  add od  $1 --kind onedrive "${OAUTH[@]}" --opt api_url=$U:8091/v1.0 --opt token_url=$U:8091/oauth2/v2.0/token
}
stored() { # what lies on the servers: by name (local, S3, SFTP keep the names) and by content (all)
  local named=0 avi=0 all=0 riff=0
  while IFS= read -r f; do
    named=$((named+1)); case "$f" in *.avi) avi=$((avi+1));; esac
  done < <(find $D-local /opt/lab/s3-data/mistarcs/tf-$EXT /home/sftpuser/tf-$EXT -type f 2>/dev/null)
  while IFS= read -r f; do
    all=$((all+1)); [ "$(head -c 4 "$f")" = "RIFF" ] && riff=$((riff+1))
  done < <(find $D-local /opt/lab/s3-data/mistarcs/tf-$EXT /home/sftpuser/tf-$EXT $D-tg $D-gdrive $D-dropbox $D-onedrive -type f -size +1k 2>/dev/null)
  echo "local/S3/SFTP: $avi of $named files named .avi; all servers: $riff of $all objects are AVI videos"
}

echo "===== $EXT: nodes with transform = video ====="
nodes video
for n in l s3 sf tg gd db od; do "$M" node test $n; done

echo "===== put 12 MiB (k=3 of 7): fragments become videos ====="
head -c 12000000 /dev/urandom > $D-a.bin
t0=$(date +%s.%N); "$M" -q put $D-a.bin /a.bin -k 3 2>&1 | tail -1; t1=$(date +%s.%N)
echo "put took $(echo "$t1 - $t0" | bc | cut -c1-5) s"
echo "on the servers: $(stored)"
"$M" health --deep | grep "/a.bin"
t0=$(date +%s.%N); "$M" -q get /a.bin -o $D-a.back 2>/dev/null; t1=$(date +%s.%N)
cmp -s $D-a.bin $D-a.back && echo "RESTORE IDENTICAL ($(echo "$t1 - $t0" | bc | cut -c1-5) s)" || echo "RESTORE MISMATCH"

echo "===== two nodes lost (local, Telegram) ====="
find $D-local $D-tg -type f -delete
"$M" health --deep | grep "/a.bin"
"$M" -q get /a.bin -o $D-a.back2 2>/dev/null
cmp -s $D-a.bin $D-a.back2 && echo "RESTORE IDENTICAL with two nodes lost" || echo "RESTORE MISMATCH"
"$M" repair --deep | tail -1
"$M" health --deep | grep "/a.bin"

echo "===== transform off on all nodes, new data plain, old videos still readable ====="
nodes none
head -c 3000000 /dev/urandom > $D-b.bin
"$M" -q put $D-b.bin /b.bin -k 3 2>&1 | tail -1
echo "on the servers: $(stored)"
"$M" -q get /a.bin -o $D-a.back3 2>/dev/null; cmp -s $D-a.bin $D-a.back3 && echo "OK: videos read with the transform off" || echo "FAIL: videos with the transform off"
"$M" -q get /b.bin -o $D-b.back 2>/dev/null; cmp -s $D-b.bin $D-b.back && echo "OK: plain fragments" || echo "FAIL: plain fragments"

echo "===== transform on again: both kinds readable ====="
nodes video
"$M" -q get /a.bin -o $D-a.back4 2>/dev/null; cmp -s $D-a.bin $D-a.back4 && echo "OK: videos" || echo "FAIL: videos"
"$M" -q get /b.bin -o $D-b.back2 2>/dev/null; cmp -s $D-b.bin $D-b.back2 && echo "OK: plain fragments with the transform on" || echo "FAIL: plain fragments with the transform on"
"$M" health --deep | grep -E "/a.bin|/b.bin"

echo "===== remote database (found by listing, names without .avi) ====="
# the nodes that can list (not Telegram), all with the video transform
sed -i '/^\[db\]/a nodes = ["l", "s3", "sf", "gd", "db", "od"]\nn = 4\nk = 2' "$MISTARCS_HOME/config.toml"
"$M" db push 2>&1 | tail -1
"$M" db status 2>&1 | head -3

for s in onedrive gdrive dropbox; do systemctl stop mistarcs-$s; done
systemctl stop mistarcs-tg
