# Maintainer: ruepp-jenkins <https://github.com/ruepp-jenkins>
pkgname=cachy-security-scanner
pkgver=0.0.0  # stamped from the release tag by scripts/set-version.sh
pkgrel=1
pkgdesc='Tray app that runs AUR malware checkers in the background and notifies on findings'
url='https://github.com/ruepp-jenkins/cachyos-security-scanner'
arch=('any')
license=('MIT')
depends=('python' 'git' 'openssh' 'pyside6' 'libnotify' 'pacman' 'sudo'
         'bubblewrap'  # sandbox for unpacking sources of packages that are in no helper cache
         'rust' 'clang' 'pkgconf' 'openssl')  # rust/clang/pkgconf/openssl: the app builds aur-scan itself
makedepends=('git')
optdepends=('aur-scanner: prebuilt aur-scan from the AUR; used instead of building it'
            'clamav: binary scans via clamdscan, on request or scheduled (clamd must be running)')
source=("$pkgname::git+$url.git#tag=v$pkgver")
sha256sums=('SKIP')  # git source pinned to a release tag

build() {
  cd "$srcdir/$pkgname"
  sh scripts/set-version.sh "$pkgver"  # the tag is the only source of the version
}

package() {
  cd "$srcdir/$pkgname"
  # Not into site-packages: the app is plain Python and must keep starting when the system's Python version changes.
  install -d "$pkgdir/usr/lib/$pkgname"
  cp -r src/cachy_sec "$pkgdir/usr/lib/$pkgname/"
  find "$pkgdir/usr/lib/$pkgname" -name __pycache__ -prune -exec rm -rf {} +
  find "$pkgdir/usr/lib/$pkgname" -type d -exec chmod 755 {} +
  find "$pkgdir/usr/lib/$pkgname" -type f -exec chmod 644 {} +
  install -Dm755 src/cachy_sec/install_update.py "$pkgdir/usr/lib/$pkgname/install-update"
  install -Dm755 data/cachy-security-scanner "$pkgdir/usr/bin/cachy-security-scanner"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 data/cachy-security-scanner.hook "$pkgdir/usr/share/libalpm/hooks/cachy-security-scanner.hook"
  install -Dm644 data/cachy-security-scanner.conf "$pkgdir/usr/lib/tmpfiles.d/cachy-security-scanner.conf"
  install -Dm644 data/cachy-security-scanner.desktop "$pkgdir/etc/xdg/autostart/cachy-security-scanner.desktop"
  install -Dm644 src/cachy_sec/icons/cachy-security-scanner.svg "$pkgdir/usr/share/icons/hicolor/scalable/apps/cachy-security-scanner.svg"
  install -Dm644 data/cachy-security-scanner.desktop "$pkgdir/usr/share/applications/cachy-security-scanner.desktop"
}
