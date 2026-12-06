# 🔄 Updates

← [Help overview](README.md)

This page explains how the app learns about new versions, how you install them and how that is kept safe.

## The short version

| Question | Answer |
|---|---|
| Where do updates come from? | **Only** the project's [GitHub Releases](https://github.com/ruepp-jenkins/aur-auto-scanner/releases) |
| What gets installed? | The **pacman package** of the release, with `pacman -U`. There is no other copy of the program |
| Does it install by itself? | **No.** It tells you; you start the installation, read a [report of the new version](#-the-check-before-the-installation), answer *yes* and type your password |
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

 [1/5] Looking up the newest release ... version 0.2.2
 [2/5] Downloading package, signature and PKGBUILD ... 0.1 MB
 [3/5] Checking the signature ... valid
 [4/5] Unpacking and scanning the new version ... done
 (report, then the question: Install this version?  [y] yes  [N] no  [o] open)
 [5/5] Installing. Command:
   /usr/bin/sudo /usr/lib/aur-auto-scanner/install-update <package> <signature>
------------------------------------------------------------
 Next: your password for sudo. ...
```

1. The package, its signature and the release's `PKGBUILD` are downloaded to `~/.cache/aur-auto-scanner/update/`. If a
   step fails, the window says why and nothing is installed.
2. The [check of the new version](#-the-check-before-the-installation) follows. Answer **y** to go on; **Enter** or **n**
   stops (nothing is changed).
3. Type your password – or close the window to cancel.
4. `install-update` checks the package again, prints its `pacman -U` call, and pacman asks for its usual confirmation.
   New dependencies are installed with it.
5. The app notices the new version and **restarts itself** as soon as no scan runs and none of its windows is open.
   Meanwhile the tray entry **Restart to apply update** says why it waits; clicking it restarts at once.

If pacman cannot download new dependencies, update the system first (`sudo pacman -Syu`) and try again.

## 🔎 The check before the installation

After the signature is verified, the terminal unpacks the package next to the `PKGBUILD` of the release and lets
**aur-scan** read both. The package is only unpacked, never run; the folder is deleted when you have answered.

```
~/.cache/aur-auto-scanner/update/<version>-…/check/
├── PKGBUILD               the file attached to the release
└── aur-auto-scanner/      what the package installs, unpacked
```

You then get a report with the output of aur-scan **exactly as aur-scan prints it**: every finding with its description,
place, code line and recommendation, and the totals. Nothing is summarized, grouped or left out. Only our own lines
come around it (which version was checked, that `aur-malware-check` was not used, notes, the folder). Then you answer:

| Answer | What happens |
|---|---|
| **y** / yes | go on: the password prompt and the installation follow |
| **n** / no, or just **Enter** (default) | nothing is installed, the folder is deleted |
| **o** / open | the folder opens in your editor (the one from the settings, as for *Open files* in the findings window) and the **same question comes again**; opening neither stops nor starts anything, so you can look first and decide |

Things to know:

- **Expect findings.** A tool that creates a timer for ClamAV and a pacman hook that runs after every package change
  uses the patterns a scanner looks for, so the report of this app is usually not empty. It is a second pair of eyes for you, not a verdict; judge the findings against the source and the release notes.
- **Only aur-scan.** `aur-malware-check` checks the system for known campaigns and cannot look into a folder; the report
  says that it was not used.
- **Without aur-scan** (not installed or built yet) the report says so and you still decide; the unpacked folder can be
  opened as well.
- The `PKGBUILD` of the release is **not signed**; the package is. The report therefore also looks at the package, and
  `install-update` still verifies the package as root.
- The check is not a replacement for the signature: nothing about it changes what root accepts.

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
