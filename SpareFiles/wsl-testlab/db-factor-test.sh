#!/usr/bin/env bash
# Wandering database: switching the second factor (codeword <-> YubiKey,
# here with the backup secret instead of a key: same answer, no device; the
# YubiKey provider plugin computes it), and
# exporting manifests (one file, a prefix, everything; local and remote mode),
# restore from a manifest file alone.
#   bash db-factor-test.sh <binary> <dir with the plugins> <wasm|so>
set -uo pipefail
B="$1"; P="$2"; EXT="${3:-wasm}"
PRE=""; [ "$EXT" = so ] && PRE="lib"
D=/opt/lab/dbf-$EXT
rm -rf $D-*; APP=$D-app; mkdir -p "$APP/plugins"; cp "$B" "$APP/mistarcs"; cp "$P/${PRE}storage_local.$EXT" "$P/${PRE}factor_yubikey.$EXT" "$APP/plugins/"
M="$APP/mistarcs"
export MISTARCS_HOME=$D-home MISTARCS_PASSWORD=labpass123456 MISTARCS_CODEWORD=alpha-codeword-1 MISTARCS_MANIFEST_PASSWORD=manifest-pass-123
"$M" init >/dev/null
for i in 1 2 3 4; do mkdir -p $D-n$i; "$M" -q node add l$i --kind local --opt path=$D-n$i >/dev/null; done
sed -i '/^\[db\]/a nodes = ["l1", "l2", "l3", "l4"]\nn = 4\nk = 2' "$MISTARCS_HOME/config.toml"
for f in a/x b/y c/z; do head -c 300000 /dev/urandom > $D-$(basename $f).bin; done
"$M" -q put $D-x.bin /a/x.bin -k 2 >/dev/null; "$M" -q put $D-y.bin /a/sub/y.bin -k 2 >/dev/null; "$M" -q put $D-z.bin /b/z.bin -k 2 >/dev/null
count() { find $D-n1 $D-n2 $D-n3 $D-n4 -type f | wc -l; }
factor() { awk '/^\[db\]/{f=1;next} /^\[/{f=0} f&&$1=="factor"{print $3}' "$MISTARCS_HOME/config.toml" | tr -d '"'; }

echo "===== db push with the codeword ====="
"$M" db push 2>&1 | tail -1
"$M" db status 2>&1 | grep -E "generation|second factor"
before=$(count)

echo "===== export: one file, a prefix, everything (own password) ====="
"$M" export /a/x.bin -o $D-x.mam --password | tail -1
"$M" export --all /a -o $D-mam-a --password | tail -1; (cd $D-mam-a && find . -type f | sort)
"$M" export --all -o $D-mam --password | tail -1; (cd $D-mam && find . -type f | sort)
"$M" export --all /nothing -o $D-mam-x 2>&1 | tail -1
echo "===== restore from a manifest file alone (catalog moved away) ====="
mv "$MISTARCS_HOME/catalog.enc" $D-catalog.saved
"$M" -q get --manifest $D-mam/b/z.bin.mam -o $D-z.back >/dev/null 2>&1 && cmp -s $D-z.bin $D-z.back && echo "OK: /b/z.bin from its manifest, no catalog" || echo "FAIL: restore from manifest"
mv $D-catalog.saved "$MISTARCS_HOME/catalog.enc"
echo "===== export in remote mode (catalog from the wandering database) ====="
"$M" --remote export --all -o $D-mam-remote --password 2>&1 | tail -1
cmp -s <(cd $D-mam && find . -type f | sort) <(cd $D-mam-remote && find . -type f | sort) && echo "OK: same manifests as from the local catalog" || echo "FAIL: remote export differs"

echo "===== switch codeword -> YubiKey (backup secret, no device) ====="
export MISTARCS_YUBIKEY_SECRET="0123 4567 89ab cdef 0011 2233 4455 6677 8899 aabb"
"$M" db factor yubikey 2>&1 | tail -1
echo "config factor: $(factor), DB fragments before/after: $before/$(count)"
"$M" db status 2>&1 | grep -E "generation|second factor"
"$M" --remote ls 2>&1 | sed 's/^/  /'
MISTARCS_YUBIKEY_SECRET="ffff 4567 89ab cdef 0011 2233 4455 6677 8899 aabb" "$M" db status 2>&1 | tail -1 | cut -c1-90
(unset MISTARCS_YUBIKEY_SECRET; "$M" db status < /dev/null 2>&1 | tail -1 | cut -c1-120)
"$M" db factor yubikey 2>&1 | tail -1
echo "===== remote mode moves it, still with the YubiKey ====="
head -c 200000 /dev/urandom > $D-w.bin
"$M" -q --remote put $D-w.bin /w.bin -k 2 >/dev/null 2>&1 && echo "put in remote mode ok"
"$M" db status 2>&1 | grep -E "generation"

echo "===== switch YubiKey -> new codeword ====="
MISTARCS_NEW_CODEWORD=beta-codeword-2 "$M" db factor codeword 2>&1 | tail -1
unset MISTARCS_YUBIKEY_SECRET
echo "config factor: $(factor)"
MISTARCS_CODEWORD=beta-codeword-2 "$M" db status 2>&1 | grep -E "generation|second factor"
MISTARCS_CODEWORD=alpha-codeword-1 "$M" db status 2>&1 | tail -1 | cut -c1-90
echo "===== change the codeword (codeword -> codeword) ====="
MISTARCS_CODEWORD=beta-codeword-2 MISTARCS_NEW_CODEWORD=gamma-codeword-3 "$M" db factor codeword 2>&1 | tail -1
MISTARCS_CODEWORD=gamma-codeword-3 "$M" db status 2>&1 | grep -E "generation"
MISTARCS_CODEWORD=beta-codeword-2 "$M" db status 2>&1 | tail -1 | cut -c1-90
echo "fragments on the nodes now: $(count) (4 files x 4 + one database version x 4 = 20 expected)"
echo "===== a switch with the wrong current factor changes nothing ====="
cp "$MISTARCS_HOME/config.toml" $D-cfg.before
MISTARCS_CODEWORD=wrong-codeword MISTARCS_YUBIKEY_SECRET="0123 4567 89ab cdef 0011 2233 4455 6677 8899 aabb" "$M" db factor yubikey 2>&1 | tail -1 | cut -c1-110
cmp -s "$MISTARCS_HOME/config.toml" $D-cfg.before && echo "OK: config unchanged, fragments $(count)" || echo "FAIL: config changed"
