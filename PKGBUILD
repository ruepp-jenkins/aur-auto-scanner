# Maintainer: ruepp-jenkins <https://github.com/ruepp-jenkins>
pkgname=aur-auto-scanner
pkgver=0.0.0  # stamped from the release tag by scripts/set-version.sh
pkgrel=1
pkgdesc='Tray app that runs AUR malware checkers in the background and notifies on findings'
url='https://github.com/ruepp-jenkins/aur-auto-scanner'
arch=('any')
replaces=('cachy-security-scanner')  # the name up to 0.2.3
conflicts=('cachy-security-scanner')
license=('MIT')
depends=('python' 'git' 'openssh' 'pyside6' 'libnotify' 'pacman' 'sudo'
         'bubblewrap'  # sandbox for unpacking sources of packages that are in no helper cache
         'rust' 'clang' 'pkgconf' 'openssl')  # rust/clang/pkgconf/openssl: the app builds aur-scan itself
makedepends=('git')
optdepends=('aur-scanner: prebuilt aur-scan from the AUR; used instead of building it'
            'clamav: binary scans via clamdscan, on request or scheduled (clamd must be running)')
source=("$pkgname::git+https://github.com/ruepp-jenkins/aur-auto-scanner.git#tag=v$pkgver")
sha256sums=('SKIP')  # git source: the release tag here (the URL is written out, a variable makes aur-scan report an unusual host), stamped to the commit of the release by set-version.sh

build() {
  cd "$srcdir/$pkgname"
  sh scripts/set-version.sh "$pkgver"  # the tag is the only source of the version
}

package() {
  cd "$srcdir/$pkgname"
  # Not into site-packages: the app is plain Python and must keep starting when the system's Python version changes.
  install -d "$pkgdir/usr/lib/$pkgname"
  cp -r src/aur_auto_scanner "$pkgdir/usr/lib/$pkgname/"
  find "$pkgdir/usr/lib/$pkgname" -name __pycache__ -prune -exec rm -rf {} +
  find "$pkgdir/usr/lib/$pkgname" -type d -exec chmod 755 {} +
  find "$pkgdir/usr/lib/$pkgname" -type f -exec chmod 644 {} +
  install -Dm755 src/aur_auto_scanner/install_update.py "$pkgdir/usr/lib/$pkgname/install-update"
  install -Dm755 data/aur-auto-scanner "$pkgdir/usr/bin/aur-auto-scanner"
  # Until 0.3.0: autostart entries in home folders start the old name.
  ln -s aur-auto-scanner "$pkgdir/usr/bin/cachy-security-scanner"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 data/aur-auto-scanner.hook "$pkgdir/usr/share/libalpm/hooks/aur-auto-scanner.hook"
  install -Dm644 data/aur-auto-scanner.conf "$pkgdir/usr/lib/tmpfiles.d/aur-auto-scanner.conf"
  install -Dm644 data/aur-auto-scanner.desktop "$pkgdir/etc/xdg/autostart/aur-auto-scanner.desktop"
  install -Dm644 src/aur_auto_scanner/icons/aur-auto-scanner.svg "$pkgdir/usr/share/icons/hicolor/scalable/apps/aur-auto-scanner.svg"
  install -Dm644 data/aur-auto-scanner.desktop "$pkgdir/usr/share/applications/aur-auto-scanner.desktop"
}
