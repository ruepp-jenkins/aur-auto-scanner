# 🎭 Rehearsing the update path

← [Help overview](README.md) · [Maintainer notes](maintainers.md)

For maintainers: try the update and the [transition from versions before 0.2.0](updates.md#-coming-from-a-version-before-020)
on a real desktop **before** publishing a release. The transition has to be rehearsed in a **fork**: old installations
only take releases with the old archive, which pre-releases do not get, and a normal release reaches every user.
Normal updates from 0.2.0 on can also be tried with a [pre-release](maintainers.md#releasing) in the main repository. Remove this page and `scripts/rehearsal.sh` with 0.3.0.

The rehearsal code points at your fork and trusts a throw-away key, so installed copies of the real app never see it.

## What you need

- A **public** fork of the repository (the app downloads without logging in) with **Actions enabled** (tab *Actions* of
  the fork).
- A CachyOS machine with `base-devel`, `git` and, for the commands below, `github-cli` (`gh auth login`). The web pages of
  GitHub work, too.

## 1. Put your own data aside

The rehearsal app uses the same folders as the real one. Quit the app (tray → **Quit**), then:

```bash
for d in ~/.config ~/.local/share ~/.cache; do
  [ -d "$d/cachy-security-scanner" ] && mv "$d/cachy-security-scanner" "$d/cachy-security-scanner.real"
done
```

## 2. Prepare

In a checkout of the commit you want to release:

```bash
scripts/rehearsal.sh YOUR-NAME/FORK-NAME          # old package from v0.0.2
```

Run the four commands it prints: push the branch, store the test key as the fork's secret, install the old package and
create release `v0.2.0` in the fork. Wait until the workflow has finished (`gh run watch --repo YOUR-NAME/FORK-NAME`).
The release must then show the package, its `.sshsig`, the `PKGBUILD`, the archive, `SHA256SUMS` and `SHA256SUMS.sig`.

> The community lists of a fork are empty until you start its workflow *Publish lists* once by hand; until then the
> blocklist scanner reports an error. That is expected.

## 3. Check the transition

Start the app from the application menu and tick off:

- [ ] After about 30 s the old version downloads the update. With 0.0.2 you then click *Restart to apply update*.
- [ ] Notification *New package needed* and the **second tray icon**. Is it visible, or in the hidden-icons area?
- [ ] *About* says that the installed package is still old.
- [ ] Click the icon: the question appears and is readable; **No** keeps the app running and the icon.
- [ ] **Yes**: a terminal opens and asks for the password. First **close the terminal** there: nothing is installed, the
      app still offers the update.
- [ ] Again **Yes**, type the password, confirm pacman. New dependencies are installed.
- [ ] The app restarts by itself (one tray icon, no second one left), the terminal stays open until you press Enter.
- [ ] `pacman -Q cachy-security-scanner` says `0.2.0-1`; `~/.local/share/cachy-security-scanner/updates` is gone.
- [ ] Log out and in again: the app starts by itself.

## 4. Check a normal update

Create a second release and let the app find it:

```bash
gh release create v0.2.1 --repo YOUR-NAME/FORK-NAME --target rehearsal-new --title v0.2.1 --notes rehearsal
```

- [ ] *Check for app updates* asks to install 0.2.1; the second icon and *Install update 0.2.1…* are there.
- [ ] Install it. The terminal runs `/usr/lib/cachy-security-scanner/install-update`, then the app restarts.
- [ ] Do this once with the app started by **autostart** (after a login) and once started from the **menu**.
- [ ] With the settings window open the restart waits, and the tray menu says why.

## 5. The other old kind

Versions from 0.0.4 on restart by themselves after their download. To rehearse that, remove everything as in step 6
(also the releases and tags `v0.2.0` and `v0.2.1` of the fork: `gh release delete v0.2.0 --repo … --cleanup-tag`, and the
fork's branch, because the next run creates it anew with another key:
`git push https://github.com/YOUR-NAME/FORK-NAME.git --delete rehearsal-new`), delete
`~/cachy-sec-rehearsal` and start again at step 2 with `scripts/rehearsal.sh YOUR-NAME/FORK-NAME v0.1.20`.

## 6. Clean up

Quit the app, then:

```bash
sudo pacman -Rns cachy-security-scanner
rm -rf ~/.config/cachy-security-scanner ~/.local/share/cachy-security-scanner ~/.cache/cachy-security-scanner
rm -f ~/.config/autostart/cachy-security-scanner.desktop
for d in ~/.config ~/.local/share ~/.cache; do
  [ -d "$d/cachy-security-scanner.real" ] && mv "$d/cachy-security-scanner.real" "$d/cachy-security-scanner"
done
rm -rf ~/cachy-sec-rehearsal
```

Install the real package again (the rehearsal version has a higher number and would never be replaced by itself):

```bash
cd /tmp && curl -LO https://github.com/ruepp-jenkins/cachyos-security-scanner/releases/latest/download/cachy-security-scanner.pkg.tar.zst && sudo pacman -U cachy-security-scanner.pkg.tar.zst
```

Finally delete the fork, or at least its secret and releases.
