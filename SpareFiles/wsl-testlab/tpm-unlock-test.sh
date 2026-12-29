#!/usr/bin/env bash
# TPM unlock aid on Linux, against swtpm (a TPM 2.0 simulator) in socket mode:
# the plugin sends the same TPM 2.0 command bytes it sends to /dev/tpmrm0.
# Seal the codeword, open the database without it, reseal on a factor
# switch, fall back to asking without the sealed file and with another TPM
# (a fresh simulator), switch off.
#   bash tpm-unlock-test.sh <binary> <dir with the plugins> <so>
set -uo pipefail
B="$1"; P="$2"
D=/opt/lab/tpm
rm -rf $D-*; mkdir -p $D-app/plugins $D-state $D-state2
cp "$B" $D-app/mistarcs; cp "$P/libfactor_tpm.so" "$P/libstorage_local.so" $D-app/plugins/
M=$D-app/mistarcs
start_tpm() {  # $1 state dir
  pkill -f "swtpm socket" 2>/dev/null; sleep 0.5
  swtpm socket --tpm2 --server type=tcp,port=2321 --ctrl type=tcp,port=2322 --tpmstate dir="$1" --flags not-need-init,startup-clear >/dev/null 2>&1 &
  sleep 1
}
start_tpm $D-state
export MISTARCS_HOME=$D-home MISTARCS_PASSWORD=tpm-master-pass-1 MISTARCS_TPM_DEVICE=tcp:127.0.0.1:2321
"$M" init >/dev/null
for i in 1 2 3 4; do mkdir -p $D-n$i; "$M" -q node add l$i --kind local --opt path=$D-n$i >/dev/null; done
sed -i '/^\[db\]/a nodes = ["l1", "l2", "l3", "l4"]\nn = 4\nk = 2' "$MISTARCS_HOME/config.toml"
MISTARCS_CODEWORD=lab-codeword-alpha "$M" db push 2>&1 | tail -1

echo "== status before"; "$M" db unlock status
echo "== 1. seal the codeword"; MISTARCS_CODEWORD=lab-codeword-alpha "$M" db unlock tpm < /dev/null 2>&1 | tail -2
echo "== 2. db status without codeword"; "$M" db status < /dev/null 2>&1 | grep -E "generation|second factor|TPM|error"
echo "== 3. wrong codeword in the environment: TPM first"; MISTARCS_CODEWORD=wrong "$M" db status < /dev/null 2>&1 | grep -E "second factor|error"
echo "== 4. sealed file: no codeword in it"; grep -c "lab-codeword" $D-home/unlock/unlock.sealed; head -c 4 $D-home/unlock/unlock.sealed; echo " ($(stat -c %s $D-home/unlock/unlock.sealed) bytes)"
echo "== 5. switch to a new codeword: resealed"; MISTARCS_NEW_CODEWORD=lab-codeword-beta "$M" db factor codeword < /dev/null 2>&1 | grep -vE "^warning" | tail -2
echo "== 6. db status without codeword after the switch"; "$M" db status < /dev/null 2>&1 | grep -E "second factor|error"
echo "== 7. another TPM (fresh simulator): falls back to asking"; start_tpm $D-state2
MISTARCS_CODEWORD=lab-codeword-beta "$M" db status < /dev/null 2>&1 | grep -E "TPM|second factor|error" | cut -c1-150
echo "== 8. back to the first TPM, sealed file moved away: asks"; start_tpm $D-state
mv $D-home/unlock/unlock.sealed $D-sealed.saved
MISTARCS_CODEWORD=lab-codeword-beta "$M" db status < /dev/null 2>&1 | grep -E "TPM|second factor|error" | cut -c1-150
mv $D-sealed.saved $D-home/unlock/unlock.sealed
"$M" db status < /dev/null 2>&1 | grep -E "second factor|error"
echo "== 9. no TPM at all"; MISTARCS_TPM_DEVICE=/dev/tpmrm0 MISTARCS_CODEWORD=lab-codeword-beta "$M" db status < /dev/null 2>&1 | grep -E "TPM|second factor|error" | cut -c1-150
echo "== 10. off"; "$M" db unlock off; "$M" db unlock status | head -1; ls $D-home/unlock/ | wc -l
pkill -f "swtpm socket"
