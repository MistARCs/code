#!/usr/bin/env bash
# Puts Debian packages into the APT repository (a checkout of MistARCs/apt)
# and signs it. Signing happens here, on this machine, with the repository's
# key; the private key never goes to GitHub.
#
#   packaging/deb/publish.sh <apt checkout> <package.deb>... [--key FINGERPRINT] [--keep N]
#
# --key   the signing key (default: the MistARCs APT signing key)
# --keep  how many versions of a package stay in the pool (default 3)
#
# Afterwards: review, commit and push the checkout (`git -C <checkout> status`).
# Needs: apt-ftparchive (apt-utils), gpg with the private key imported.
set -euo pipefail
# gpg asks for the passphrase in this terminal (without it: "Inappropriate ioctl for device")
export GPG_TTY=${GPG_TTY:-$(tty 2>/dev/null || true)}

KEY=B453B253C1DDE00F3DBF6CEBC6F437CAC35FD599
KEEP=3
REPO=""
DEBS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --key) KEY=$2; shift 2 ;;
        --keep) KEEP=$2; shift 2 ;;
        *.deb) DEBS+=("$1"); shift ;;
        *) [ -z "$REPO" ] && REPO=$1 || { echo "unexpected argument: $1" >&2; exit 2; }; shift ;;
    esac
done
[ -n "$REPO" ] && [ -d "$REPO" ] || { echo "usage: $0 <apt checkout> <package.deb>... [--key FPR] [--keep N]" >&2; exit 2; }
gpg --list-secret-keys "$KEY" >/dev/null 2>&1 || { echo "the signing key $KEY is not in this gpg (import it first)" >&2; exit 1; }

SUITE=stable
COMPONENT=main
ARCH=amd64
cd "$REPO"

# 1. the packages into the pool (pool/main/<first letter>/<name>/)
for deb in "${DEBS[@]}"; do
    name=$(dpkg-deb --field "$deb" Package)
    dir="pool/$COMPONENT/${name:0:1}/$name"
    mkdir -p "$dir"
    cp "$deb" "$dir/"
    echo "added $(basename "$deb")"
    # only the newest versions stay
    ls -1 "$dir"/*.deb | while read -r f; do echo "$(dpkg-deb --field "$f" Version) $f"; done \
        | sort -V -r | tail -n +$((KEEP + 1)) | while read -r _ old; do rm -f "$old"; echo "removed $(basename "$old")"; done
done

# 2. the index
BIN="dists/$SUITE/$COMPONENT/binary-$ARCH"
mkdir -p "$BIN"
apt-ftparchive packages "pool/$COMPONENT" > "$BIN/Packages"
gzip -9nkf "$BIN/Packages"
apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=MistARCs \
    -o APT::FTPArchive::Release::Label=MistARCs \
    -o APT::FTPArchive::Release::Suite=$SUITE \
    -o APT::FTPArchive::Release::Codename=$SUITE \
    -o APT::FTPArchive::Release::Architectures=$ARCH \
    -o APT::FTPArchive::Release::Components=$COMPONENT \
    -o "APT::FTPArchive::Release::Description=MistARCs (alpha test channel)" \
    release "dists/$SUITE" > "dists/$SUITE/Release.new"
mv "dists/$SUITE/Release.new" "dists/$SUITE/Release"

# 3. signed: InRelease (inline) and Release.gpg (detached); gpg asks for the passphrase
rm -f "dists/$SUITE/InRelease" "dists/$SUITE/Release.gpg"
gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --clearsign -o "dists/$SUITE/InRelease" "dists/$SUITE/Release"
gpg --batch --yes --local-user "$KEY" --digest-algo SHA512 --armor --detach-sign -o "dists/$SUITE/Release.gpg" "dists/$SUITE/Release"
gpg --verify "dists/$SUITE/InRelease" 2>&1 | grep -E "Good signature|BAD" || { echo "the signature does not verify" >&2; exit 1; }

echo "== $(grep -c '^Package:' "$BIN/Packages") package version(s) in $SUITE; now review, commit and push $REPO"
