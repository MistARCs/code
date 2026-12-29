#!/usr/bin/env bash
# Builds a small FAT disk image (label MISTARCS) with the static binary and
# tails-test.sh, with the lab's onion address and SFTP host key filled in.
# Usage (as root in WSL, from this directory):
#   bash make-tails-disk.sh /path/to/mistarcs [out.img]
# (set TEST=/path/to/tails-test.sh if not run from this directory)
set -euo pipefail
BIN=$1
OUT=${2:-/opt/tails-vm/mistarcs-disk.img}
TEST=${TEST:-$PWD/tails-test.sh}
[ -s "$TEST" ] || { echo "tails-test.sh not found at $TEST"; exit 1; }
source /opt/lab/lab.env
ONION=$(cat /var/lib/tor/mistarcs-sftp/hostname)
S3ONION=$(cat /var/lib/tor/mistarcs-s3/hostname)
S3ONION=${S3ONION%.onion}

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
mkfs.vfat -n MISTARCS -C "$OUT" 65536 >/dev/null
FILLED=$(mktemp)
sed -e 's/\r$//' -e "s/__ONION__/$ONION/" -e "s/__S3ONION__/$S3ONION/g" -e "s|__HOSTKEY__|$SFTP_HOSTKEY|" "$TEST" > "$FILLED"
mcopy -i "$OUT" "$BIN" ::mistarcs
mcopy -i "$OUT" "$FILLED" ::tails-test.sh
rm -f "$FILLED"
mdir -i "$OUT" ::
echo "onion: $ONION"
