# 🔄 Updates

← [Help overview](README.md)

This page explains how the app learns about new versions, how you install them and how that is kept safe.

## The short version

| Question | Answer |
|---|---|
| Where do updates come from? | **Only** the project's [GitHub Releases](https://github.com/ruepp-jenkins/aur-auto-scanner/releases) |
| What gets installed? | The **pacman package** of the release, with `pacman -U`. There is no other copy of the program |
| Does it install by itself? | **No.** It tells you; you start the installation and type your password |
| Are packages checked? | ✅ Every package is **signed**; it is checked after the download and again by root right before installing |
| When does it look? | 30 seconds after start, then daily (if automatic checks are on), or *Check for app updates* |
| Can I turn it off? | ✅ *Settings → Check for app updates automatically* |
| Test versions? | Releases marked *pre-release* are offered **only** with *Settings → Also offer pre-releases* (off by default) |

## Installing an update

When a newer release exists, the app **never opens a window by itself**. You get:

- One notification per version (and again when you use *Check for app updates*).
- A **second tray icon** (an orange arrow) appears next to the app's icon – your desktop decides where it places it; in
  KDE Plasma it may end up in the hidden-icons area.
- The tray menu gets the entry **Install update X…**.

Click the icon, or choose the entry (or *Install update X…* in the icon's right-click menu). A **terminal** opens at
once and shows the whole update:

```
------------------------------------------------------------
 AUR Auto Scanner - update
------------------------------------------------------------
 Installed version : 0.2.1

 [1/4] Looking up the newest release ... version 0.2.2
 [2/4] Downloading package and signature ... 0.1 MB
 [3/4] Checking the signature ... valid
 [4/4] Installing. Command:
   /usr/bin/sudo /usr/lib/aur-auto-scanner/install-update <package> <signature>
------------------------------------------------------------
 Next: your password for sudo. ...
```

1. The package and its signature are saved in `~/.cache/aur-auto-scanner/update/`. If a step fails, the window
   says why and nothing is installed.
2. Type your password – or close the window to cancel.
3. `install-update` checks the package again, prints its `pacman -U` call, and pacman asks for its usual confirmation.
   New dependencies are installed with it.
4. The app notices the new version and **restarts itself** as soon as no scan runs and none of its windows is open.
   Meanwhile the tray entry **Restart to apply update** says why it waits; clicking it restarts at once.

If pacman cannot download new dependencies, update the system first (`sudo pacman -Syu`) and try again.

The app also restarts when you install a new package yourself, with the version you want:

```bash
VERSION=0.2.4   # from the releases page; see "Version lines" below
cd /tmp && curl -LO https://github.com/ruepp-jenkins/aur-auto-scanner/releases/download/v$VERSION/aur-auto-scanner.pkg.tar.zst && sudo pacman -U aur-auto-scanner.pkg.tar.zst
```

Take the newest version of your own [version line](#-version-lines), not simply the latest release: by hand nothing
stops you from skipping the step that prepares the next line. This way also skips the signature check of the app.

## 🪜 Version lines

A version updates only up to the line it knows, for example **0.2.x**: a 0.3 release that already exists is not offered
yet. Before the project moves on, it publishes a last 0.2 release that allows 0.3. You install that one first, and the
next check offers 0.3. So an update never skips the step that prepares it, however long you waited.

## 🧪 Pre-releases

Pre-releases are test versions. Without the opt-in the app never offers them. With the opt-in, installing one works like any other update. To go back to the last normal version
before a newer one appears, use `sudo pacman -U` with its package.

## 🔐 How it is kept safe

```mermaid
sequenceDiagram
    participant App
    participant GH as GitHub Releases
    participant Root as install-update (root)
    App->>GH: list releases (HTTPS, github.com only)
    App->>App: you click: open a terminal
    App->>GH: (terminal) package + .sshsig
    App->>App: (terminal) verify the signature
    App->>Root: (terminal) sudo
    Root->>Root: copy both into a folder only root can write
    Root->>Root: verify the copy, package name, newer version
    Root->>Root: pacman -U the copy
    App->>App: notice the new version, restart when idle
```

- The program lives in `/usr/lib/aur-auto-scanner/` and belongs to root. It is started with `python -I`, so no
  environment variable or file in your home folder can take its place.
- `install-update` checks **its own copy** and installs exactly that copy: the downloaded file cannot be swapped while
  you type your password. It refuses a missing or wrong signature, another package, and a version that is not newer
  (no downgrades). It also refuses a version [beyond the allowed line](#-version-lines).
- The public key is built into the app and the script. Without a valid signature nothing is installed.
- **Limits:** this protects against a manipulated download. It cannot protect against software that already controls your
  user session (it could put any command in front of a password prompt). Whoever holds the release key can install as
  root. To go back to an older version, use `sudo pacman -U` with that release's package yourself.
- There is no automatic fallback: if a new version does not start, a notification says so and names the releases page.

## 🚚 Coming from "CachyOS Security Scanner"

Up to 0.2.3 the project was called *CachyOS Security Scanner* (package `cachy-security-scanner`).

> ⚠️ **Those versions cannot update themselves to the new name.** They do not even announce it: they only look for a
> package with the old name and keep saying they are up to date. Install **AUR Auto Scanner** by hand, once.

1. Quit the old app (tray menu → **Quit**).
2. Download and install the new package:

   ```bash
   cd /tmp && curl -LO https://github.com/ruepp-jenkins/aur-auto-scanner/releases/latest/download/aur-auto-scanner.pkg.tar.zst && sudo pacman -U aur-auto-scanner.pkg.tar.zst
   ```

3. pacman asks **`Remove cachy-security-scanner? [y/N]`**, because the new package replaces the old one. Answer **y**;
   with the default *No* nothing changes.
4. Start **AUR Auto Scanner** from the application menu.

- At the first start it takes over your settings, history, downloaded scanners and your autostart choice. The folders
  are renamed from `cachy-security-scanner` to `aur-auto-scanner`.
- The desktop may treat it as a new program: check the tray icon's visibility and notification settings.
- This way skips the signature check of the app; later updates are checked as usual.

## If an update does not install

| Symptom | Check |
|---|---|
| "NOT installed: download failed" | network / GitHub reachable? |
| "NOT installed: signature verification failed" / "…the signature of the package is not valid" | do not retry blindly: report it in an issue. It can also mean the release is incomplete |
| "NOT installed: version … is not newer" | that version (or a newer one) is installed already |
| "NOT installed: version … is beyond …" | install the newest version of that line first ([Version lines](#-version-lines)) |
| pacman cannot retrieve files | `sudo pacman -Syu`, then try again |
| no terminal opens | the app shows the command to run by hand |
| no second icon | look in the hidden-icons area of the tray; the menu entry is always there |
| the app does not restart | a window is open or a scan is running; close it, or use *Restart to apply update* |

## Checking your version

- Tray menu → **About**: version, commit and kind of installation.
- **Settings → bottom of the dialog**: *version X*.
- The help button opens the documentation of the **tag of your version**.

More for maintainers: [Maintainer notes](maintainers.md#how-updates-reach-users).
