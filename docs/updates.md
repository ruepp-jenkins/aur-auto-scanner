# 🔄 Updates

← [Help overview](README.md)

This page explains how the app learns about new versions, how you install them and how that is kept safe.

## The short version

| Question | Answer |
|---|---|
| Where do updates come from? | **Only** the project's [GitHub Releases](https://github.com/ruepp-jenkins/cachyos-security-scanner/releases) |
| What gets installed? | The **pacman package** of the release, with `pacman -U`. There is no other copy of the program |
| Does it install by itself? | **No.** It tells you; you start the installation and type your password |
| Are packages checked? | ✅ Every package is **signed**; it is checked after the download and again by root right before installing |
| When does it look? | 30 seconds after start, then daily (if automatic checks are on), or *Check for app updates* |
| Can I turn it off? | ✅ *Settings → Check for app updates automatically* |
| Test versions? | Releases marked *pre-release* are offered **only** with *Settings → Also offer pre-releases* (off by default) |

## Installing an update

When a newer release exists:

- one notification per version,
- a **second tray icon** (an orange arrow) next to the app's icon – your desktop decides where it places it; in KDE
  Plasma it may end up in the hidden-icons area,
- a menu entry **Install update X…**.

Click the icon or the entry, answer **Yes**, and:

1. The app downloads the package and its signature to `~/.cache/cachy-security-scanner/update/` and checks them.
2. A terminal opens. It first says what it is: the app's update, the installed and the new version, and that the
   signature of the download is valid. It shows the command and then runs it,
   `sudo /usr/lib/cachy-security-scanner/install-update <package> <signature>`: type your password (or close the window
   to cancel). After its check the script also prints the `pacman -U` call before making it.
3. The script checks again and pacman asks for its usual confirmation. New dependencies are installed with it.
4. The app notices the new version and **restarts itself** as soon as no scan runs and none of its windows is open.
   Meanwhile the tray entry **Restart to apply update** says why it waits; clicking it restarts at once.

If pacman cannot download new dependencies, update the system first (`sudo pacman -Syu`) and try again.

The app also restarts when you install a new package yourself. The question window shows the command for exactly the
offered version. In general, with the version you want:

```bash
VERSION=0.2.0   # from the releases page; see "Version lines" below
cd /tmp && curl -LO https://github.com/ruepp-jenkins/cachyos-security-scanner/releases/download/v$VERSION/cachy-security-scanner.pkg.tar.zst && sudo pacman -U cachy-security-scanner.pkg.tar.zst
```

Take the newest version of your own [version line](#-version-lines), not simply the latest release: by hand nothing
stops you from skipping the step that prepares the next line. This way also skips the signature check of the app.

## 🪜 Version lines

A version updates only up to the line it knows, for example **0.2.x**: a 0.3 release that already exists is not offered
yet. Before the project moves on, it publishes a last 0.2 release that allows 0.3. You install that one first, and the
next check offers 0.3. So an update never skips the step that prepares it, however long you waited.

## 🧪 Pre-releases

Pre-releases are test versions. Without the opt-in the app never offers them, and installations older than 0.2.0 cannot
see them at all. With the opt-in, installing one works like any other update. To go back to the last normal version
before a newer one appears, use `sudo pacman -U` with its package.

## 🔐 How it is kept safe

```mermaid
sequenceDiagram
    participant App
    participant GH as GitHub Releases
    participant Root as install-update (root)
    App->>GH: list releases (HTTPS, github.com only)
    App->>GH: after your Yes: package + .sshsig
    App->>App: verify the signature
    App->>Root: sudo, in a terminal
    Root->>Root: copy both into a folder only root can write
    Root->>Root: verify the copy, package name, newer version
    Root->>Root: pacman -U the copy
    App->>App: notice the new version, restart when idle
```

- The program lives in `/usr/lib/cachy-security-scanner/` and belongs to root. It is started with `python -I`, so no
  environment variable or file in your home folder can take its place.
- `install-update` checks **its own copy** and installs exactly that copy: the downloaded file cannot be swapped while
  you type your password. It refuses a missing or wrong signature, another package, and a version that is not newer
  (no downgrades). It also refuses a version [beyond the allowed line](#-version-lines).
- The public key is built into the app and the script. Without a valid signature nothing is installed.
- **Limits:** this protects against a manipulated download. It cannot protect against software that already controls your
  user session (it could put any command in front of a password prompt). Whoever holds the release key can install as
  root. To go back to an older version, use `sudo pacman -U` with that release's package yourself.
- There is no automatic fallback: if a new version does not start, a notification says so and names the releases page.

## 🚚 Coming from a version before 0.2.0

Older versions downloaded new code into your home folder and ran it on top of the installed package. They receive 0.2.0
the same way, **one last time**. After that the app says **New package needed**:

- Click the second tray icon (or *Install the new package X…*), answer **Yes**, type your password. From then on only
  pacman holds the program, and the old download folder is deleted.
- Versions 0.0.1 to 0.0.3 do not restart by themselves after the download: use *Restart to apply update*, or log in again.
- If you had automatic updates switched off, use *Check for app updates* once.
- You may refuse: scanning continues, but **there are no further updates** until the package is installed.
- The same step by hand: the command in the question window, or the one above with the newest **0.2** version.

The old way keeps working for all 0.2.x releases; from 0.3.0 on, releases only carry the package. Versions before
0.2.0 only look at the 20 newest releases: if you wait very long and they find nothing, install the package by hand.

## If an update does not install

| Symptom | Check |
|---|---|
| "Update failed: download failed" | network / GitHub reachable? |
| "signature verification failed" / "NOT installed: the signature…" | do not retry blindly: report it in an issue. It can also mean the release is incomplete |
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
