#!/usr/bin/env bash
# Prepare a rehearsal of the update path in a fork: see docs/rehearsal.md. Remove with bridge.py in 0.3.0.
#
#   scripts/rehearsal.sh <your-github-name>/<fork-name> [old-tag]
#
# Creates ~/cachy-sec-rehearsal with a throw-away signing key, a clone with two branches that point at the fork and
# trust that key, and the "old package" built from the old tag. It pushes nothing, publishes nothing and installs
# nothing; the commands for that are printed at the end.
set -euo pipefail

MAIN="ruepp-jenkins/cachyos-security-scanner"
die() { echo "error: $*" >&2; exit 1; }

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: $0 <your-github-name>/<fork-name> [old-tag, default v0.0.2]"
FORK="$1"
OLD="${2:-v0.0.2}"
[[ "$FORK" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "'$FORK' is not owner/name"
[ "${FORK,,}" != "${MAIN,,}" ] || die "that is the main repository: a rehearsal release there would reach every user"
for tool in git ssh-keygen makepkg; do command -v "$tool" >/dev/null || die "$tool is missing"; done
[ "$(id -u)" != 0 ] || die "run as your normal user (makepkg refuses root)"

SOURCE="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${REHEARSAL_DIR:-$HOME/cachy-sec-rehearsal}"
[ ! -e "$WORK" ] || die "$WORK exists already; remove it first"
git -C "$SOURCE" rev-parse -q --verify "refs/tags/$OLD" >/dev/null || die "tag $OLD not found (git fetch --tags)"
[ -z "$(git -C "$SOURCE" status --porcelain)" ] || die "uncommitted changes in $SOURCE"
HEAD_COMMIT="$(git -C "$SOURCE" rev-parse HEAD)"

mkdir -m 700 "$WORK"
ssh-keygen -q -t ed25519 -N "" -C "rehearsal key" -f "$WORK/key"
PUB="$(cat "$WORK/key.pub")"
git clone -q "$SOURCE" "$WORK/repo"
cd "$WORK/repo"

adapt() {  # point the checked out code at the fork and at the test key
    git grep -lzF "$MAIN" -- src tests PKGBUILD scripts/check-old-updaters.py .github 2>/dev/null \
        | xargs -0 -r sed -i "s|$MAIN|$FORK|g"
    sed -i "s|^SIGNER_PUBKEY = \".*\"|SIGNER_PUBKEY = \"$PUB\"|" src/cachy_sec/updater.py
    [ ! -f src/cachy_sec/install_update.py ] || sed -i "s|^PUBKEY = \".*\"|PUBKEY = \"$PUB\"|" src/cachy_sec/install_update.py
    grep -qF "$PUB" src/cachy_sec/updater.py || die "could not set the test key"
    grep -qF "$FORK" src/cachy_sec/updater.py || die "could not set the repository"
    git -c user.name=rehearsal -c user.email=rehearsal@invalid commit -qam "rehearsal: $FORK with a test key (never merge)"
}

git checkout -q -b rehearsal-old "refs/tags/$OLD"
adapt
git checkout -q -b rehearsal-new "$HEAD_COMMIT"
adapt

OLDVER="${OLD#v}"
mkdir "$WORK/old-package"
git show rehearsal-old:PKGBUILD > "$WORK/old-package/PKGBUILD"
sed -i "s/^pkgver=.*/pkgver=$OLDVER/; s|^source=.*|source=(\"\$pkgname::git+file://$WORK/repo#branch=rehearsal-old\")|" \
    "$WORK/old-package/PKGBUILD"
# -s installs missing build dependencies (asks for your password)
(cd "$WORK/old-package" && makepkg -f ${MAKEPKG_FLAGS:--s})
OLD_PACKAGE="$(ls "$WORK"/old-package/cachy-security-scanner-"$OLDVER"-*.pkg.tar.zst)"

cat <<END

Prepared in $WORK. Nothing was pushed or installed. Next (details: docs/rehearsal.md):

  1) git -C $WORK/repo push https://github.com/$FORK.git rehearsal-new v0.0.2 v0.1.20
  2) gh secret set RELEASE_SIGNING_KEY --repo $FORK < $WORK/key
  3) sudo pacman -U $OLD_PACKAGE
  4) gh release create v0.2.0 --repo $FORK --target rehearsal-new --title v0.2.0 --notes rehearsal
END
