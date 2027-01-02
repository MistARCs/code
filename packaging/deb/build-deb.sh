#!/usr/bin/env bash
# Builds the Debian package of MistARCs: the static program (x86_64 musl,
# runs on every Debian, Ubuntu and Tails) and the official plugins as WASM.
#
#   packaging/deb/build-deb.sh [output directory]      (default: target/deb)
#
# Needs: Rust with the targets x86_64-unknown-linux-musl, wasm32-unknown-unknown
# and wasm32-wasip1, musl-tools, dpkg-deb. Run from anywhere in the repository;
# it builds the last commit (HEAD) from a fresh clone.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/../.." && pwd))
OUT=${1:-$ROOT/target/deb}
TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}

# Only the committed state is built: a fresh clone of HEAD, so the package
# matches its commit exactly (no "+dirty" in `mistarcs version`, also when a
# Windows checkout is built from WSL and its line endings look changed).
# Uncommitted changes are not in the package; real ones are named here.
# A checkout owned by another user (e.g. /mnt/c seen from WSL as root) is
# trusted for these git calls only.
TRUST=(-c safe.directory="$ROOT" -c safe.directory="$ROOT/.git")
if [ -n "$(git "${TRUST[@]}" -C "$ROOT" -c core.autocrlf=true status --porcelain --untracked-files=no 2>/dev/null)" ]; then
    echo "warning: uncommitted changes in $ROOT are not in the package (it is built from HEAD)" >&2
fi
SRC=$(mktemp -d)
trap 'rm -rf "$SRC"' EXIT
# (the upload-pack the clone starts must trust the checkout too)
git "${TRUST[@]}" clone --quiet --no-hardlinks \
    --upload-pack="git -c safe.directory=$ROOT -c safe.directory=$ROOT/.git upload-pack" "$ROOT" "$SRC/src"
# the same commit under the same branch name, for `mistarcs version`
git -C "$SRC/src" checkout --quiet -B "$(git "${TRUST[@]}" -C "$ROOT" rev-parse --abbrev-ref HEAD)" "$(git "${TRUST[@]}" -C "$ROOT" rev-parse HEAD)"
cd "$SRC/src"

PLUGINS_WASM=(local ftp webdav s3 imap telegram onedrive gdrive dropbox smb)
FACTORS_WASM=(yubikey)

echo "== building the program (static, x86_64-unknown-linux-musl)"
cargo build --release -p mistarcs --target x86_64-unknown-linux-musl
echo "== building the plugins (WASM)"
pkgs=()
for p in "${PLUGINS_WASM[@]}" "${FACTORS_WASM[@]}"; do pkgs+=(-p "mistarcs-plugin-$p"); done
cargo build --release "${pkgs[@]}" --target wasm32-unknown-unknown
cargo build --release -p mistarcs-plugin-sftp --target wasm32-wasip1

BIN=$TARGET_DIR/x86_64-unknown-linux-musl/release/mistarcs
WASM=$TARGET_DIR/wasm32-unknown-unknown/release
WASI=$TARGET_DIR/wasm32-wasip1/release

# version: the crate version as an alpha snapshot, e.g. 0.1.0~alpha.20261231+g1a2b3c4
crate_version=$(tr -d '\r' < Cargo.toml | sed -n 's/^version *= *"\(.*\)"/\1/p' | head -1)
commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
version="${crate_version}~alpha.$(date -u +%Y%m%d%H%M)+g${commit}"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE" "$SRC"' EXIT
install -d "$STAGE/DEBIAN" "$STAGE/usr/bin" "$STAGE/usr/lib/mistarcs/plugins" "$STAGE/usr/share/doc/mistarcs"
install -m 0755 "$BIN" "$STAGE/usr/bin/mistarcs"
for p in "${PLUGINS_WASM[@]}"; do install -m 0644 "$WASM/storage_$p.wasm" "$STAGE/usr/lib/mistarcs/plugins/"; done
for p in "${FACTORS_WASM[@]}"; do install -m 0644 "$WASM/factor_$p.wasm" "$STAGE/usr/lib/mistarcs/plugins/"; done
install -m 0644 "$WASI/storage_sftp.wasm" "$STAGE/usr/lib/mistarcs/plugins/"
# the manifests embedded: MistARCs compiles a plugin only when it is used
"$STAGE/usr/bin/mistarcs" plugins embed "$STAGE"/usr/lib/mistarcs/plugins/*.wasm >/dev/null

cat > "$STAGE/usr/share/doc/mistarcs/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: MistARCs
Source: https://github.com/MistARCs/code

Files: *
License: AGPL-3.0-or-later
 The full text is in the LICENSE file of the source repository and at
 https://www.gnu.org/licenses/agpl-3.0.txt
EOF

size=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: mistarcs
Version: $version
Section: utils
Priority: optional
Architecture: amd64
Maintainer: MistARCs <https://github.com/MistARCs/code/issues>
Installed-Size: $size
Suggests: tor, pcscd
Homepage: https://github.com/MistARCs/code
Description: zero-knowledge storage spread over many storages (alpha)
 MistARCs encrypts files on this computer and spreads them, erasure coded,
 over many storages (S3, WebDAV, SFTP, SMB, IMAP, cloud drives and more), so
 that no single storage holds anything readable and some may fail.
 .
 Static program with the official plugins as WASM; runs on Debian, Ubuntu
 and Tails. Alpha: do not rely on it for real data yet.
EOF

mkdir -p "$OUT"
deb="$OUT/mistarcs_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$deb" >/dev/null
echo "== built $deb"
dpkg-deb --info "$deb" | sed -n '/Package:/,/Homepage:/p'
dpkg-deb --contents "$deb" | awk '{print $6}'
