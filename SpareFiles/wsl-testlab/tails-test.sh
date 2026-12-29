#!/usr/bin/env bash
# MistARCs test inside Tails. Copied onto a small FAT disk (label MISTARCS) next
# to the static binary by make-tails-disk.sh; in Tails run:
#   bash /media/amnesia/MISTARCS/tails-test.sh
# The result is also written back to the disk as result.txt.
set -u
D=$(dirname "$(readlink -f "$0")")
W=$HOME/mistarcs-test
rm -rf "$W"; mkdir -p "$W"
exec > >(tee "$D/result.txt") 2>&1

# FAT has no exec bit: run the binary from the (RAM-backed) home instead
cp "$D/mistarcs" "$W/" && chmod +x "$W/mistarcs"
M="$W/mistarcs"
export MISTARCS_HOME="$W/home" MISTARCS_PASSWORD=labpass123456

echo "== MistARCs Tails test, $(date -u +%FT%TZ)"
grep -m1 TAILS_VERSION_ID /etc/os-release 2>/dev/null || cat /etc/os-release | head -2

echo "== 1. static binary runs without dependencies"
"$M" --version && echo "PASS binary" || { echo "FAIL binary"; exit 1; }

echo "== 2. local cycle: 4 folder nodes, k=2, wipe 2, restore"
"$M" init >/dev/null
for n in n1 n2 n3 n4; do mkdir -p "$W/$n"; "$M" -q node add "$n" --kind local --opt path="$W/$n" >/dev/null 2>&1; done
head -c 8000000 /dev/urandom > "$W/orig.bin"
"$M" -q put "$W/orig.bin" /orig.bin --nodes n1,n2,n3,n4 -k 2 2>/dev/null | tail -1
rm -rf "$W/n1"/* "$W/n2"/*
if "$M" -q get /orig.bin -o "$W/back.bin" 2>/dev/null && cmp -s "$W/orig.bin" "$W/back.bin"; then
  echo "PASS local: restored byte-identical with 2 of 4 nodes wiped"
else
  echo "FAIL local"
fi

echo "== 3. Tor path: sftp onion service through Tails' Tor (127.0.0.1:9050)"
printf '\n[proxy]\ntor = true\n' >> "$MISTARCS_HOME/config.toml"
"$M" -q node add osftp --kind sftp --opt host=__ONION__ --opt port=22 \
  --opt user=sftpuser --opt password=sftppass --opt host_key="__HOSTKEY__" >/dev/null 2>&1
ok=0
for t in 1 2 3; do
  if "$M" node test osftp; then ok=1; break; fi
  echo "(retry $t)"; sleep 15
done
[ $ok = 1 ] && echo "PASS tor: sftp over Tor to the onion service" || echo "FAIL tor"

echo "== 4. data over Tor: put/get through the onion"
if [ $ok = 1 ]; then
  head -c 2000000 /dev/urandom > "$W/tor.bin"
  # 2 local nodes + the onion node, k=2: the onion holds one fragment per segment
  "$M" -q put "$W/tor.bin" /tor.bin --nodes n3,n4,osftp -k 2 2>/dev/null | tail -1
  rm -rf "$W/n3"/*   # force the restore to use the onion fragment
  if "$M" -q get /tor.bin -o "$W/tor.back" 2>/dev/null && cmp -s "$W/tor.bin" "$W/tor.back"; then
    echo "PASS tor data: restore byte-identical using the onion fragment"
  else
    echo "FAIL tor data"
  fi
else
  echo "SKIP tor data (onion not reachable)"
fi

echo "== 5. route of an OpenDAL node (it does not use our SOCKS proxy)"
# Tails does not block such traffic, it routes it through Tor at network level.
# So the question is not "blocked?" but "did it get out, and via Tor?".
echo "system route check: $(curl -s --max-time 60 https://check.torproject.org/api/ip)"
"$M" -q node add clear --kind s3 --opt bucket=x --opt region=us-east-1 \
  --opt endpoint=https://example.com --opt access_key_id=x --opt secret_access_key=x >/dev/null 2>&1
out=$(timeout 90 "$M" node test clear 2>&1)
if echo "$out" | grep -q "status: "; then
  echo "INFO: the s3 node reached the server ($(echo "$out" | grep -oE 'status: [0-9]+' | head -1)," \
       "edge $(echo "$out" | grep -oE 'cf-ray[^,]*' | head -1)) - via Tails' Tor routing, not our proxy"
else
  echo "INFO: the s3 node did not reach the server: $(echo "$out" | tail -1)"
fi

echo "== 6. proof: OpenDAL s3 node to an ONION-only S3 server (reachable only through Tor)"
# The node logs the source of every connection (socat on the server side).
# If this works, OpenDAL traffic in Tails demonstrably went through Tor.
echo "marker: $(date -u +%FT%TZ)"
echo "system resolver for the onion: $(getent hosts __S3ONION__.onion || echo 'no address')"
"$M" -q node add os3 --kind s3 --opt bucket=mistarcs --opt region=us-east-1 \
  --opt endpoint=http://__S3ONION__.onion \
  --opt access_key_id=MISTARCSKEY --opt secret_access_key=MISTARCSSECRET0123 >/dev/null 2>&1
ok=0
for t in 1 2 3; do
  if timeout 180 "$M" node test os3; then ok=1; break; fi
  echo "(retry $t)"; sleep 15
done
if [ $ok = 1 ]; then
  echo "PASS onion-s3: OpenDAL traffic reached an onion-only server, so it went through Tor"
else
  echo "RESULT onion-s3: not reachable (Tails may not resolve .onion for apps that do not use Tor themselves)"
fi

echo "== done"
