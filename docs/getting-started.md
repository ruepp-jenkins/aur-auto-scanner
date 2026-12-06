# 🚀 Getting started

← [Help overview](README.md)

## Install

1. Open the [Releases page](https://github.com/ruepp-jenkins/aur-auto-scanner/releases) and pick the newest release.
2. Under **Assets** download `aur-auto-scanner.pkg.tar.zst`.
3. Install it from the download folder:

   ```bash
   sudo pacman -U aur-auto-scanner.pkg.tar.zst
   ```

   pacman installs the dependencies (`python`, `pyside6`, `git`, `openssh`, `libnotify`, `bubblewrap`, `rust`, …) on its own.
4. Start **AUR Auto Scanner** from the application menu. The welcome tour asks whether it should start at login;
   the installation does not set that up by itself (see [autostart](settings.md#general)).

> 💡 No `.pkg.tar.zst` in a release? Download the `PKGBUILD` of that release into an empty folder and run `makepkg -si`.

**Remove it again:** `sudo pacman -Rns aur-auto-scanner`
(your settings and history stay in your home folder, see [where data is stored](how-it-works.md#-files-the-app-writes)).

## 🧭 The welcome tour

At the first start a window with six short steps opens:

1. **Welcome** – the independent projects that do the scanning, with links, and the warning that you use the app at
   your own risk ([MIT License](https://github.com/ruepp-jenkins/aur-auto-scanner/blob/master/LICENSE), no
   warranty, no liability).
2. **What this app does** – it runs scans and notifies; it does not change your system on its own. The one thing it
   checks itself is the project's own blocklist, meant for emergencies.
3. **Which scanners?** – `aur-malware-check`, `aur-scan`, automatic ClamAV scans. Each has a **Recommended settings…**
   button that first lists what it changes, why, and the effects; nothing happens until you click **Apply**.
4. **Community lists and missing packages** – blocklist, false-positive list and
   [downloading missing packages](scanner-lifecycle.md#-packages-that-no-helper-cache-holds), each with its risk. Ticking
   *Download and unpack missing AUR packages* first asks you to confirm and explains what is downloaded and run.
5. **When to scan?** – at start, after package changes, at intervals, skipping on battery,
   postponing in [gaming mode](settings.md#when-to-scan), and whether the app starts at login (off unless you tick it).
6. **Ready** – a summary, then **Save and close** or **Save and open settings**.

Your choices are taken over **only** with one of those two buttons. **Skip tour** (or closing the window) keeps the
current settings. Either way the tour does not appear again by itself; open it any time with **Show welcome tour** at the
bottom of the [settings](settings.md#general). The tour and the settings are never open at the same time.

On a **new installation** the automatic scans wait until you close the tour, and then run with your choices. Scans you
start from the tray are not held back. After updating from a version without the tour it appears once, filled with your
current settings, and scanning continues meanwhile. The [AUR helper hint](aur-helpers.md#-the-start-up-hint) comes
after the tour.

## What happens in the first minutes

The delays count from the start of the app; on a new installation nothing is scanned before the tour is closed.

| When | What happens |
|---|---|
| right after start | the tray icon appears (blue app icon, no result yet) and, the first time, the welcome tour; only **one** instance can run per login |
| ~3 s | the [community lists](scanners-and-lists.md#-community-lists) are downloaded and verified |
| ~1 min (default delay) | the **first scan** runs: the scanners are cloned/updated from GitHub into your home folder, then they scan |
| ~30 s | an update check for the app itself runs (then daily) |
| when done | the tray icon turns green / orange / red (or shows a ❌ if a scanner could not run) |

The first scan can take a few minutes: the scanner programs are downloaded, and `aur-scan` (if you switched it on) is
**compiled** with Rust once.

All of this runs with **low CPU and I/O priority**, so it should not disturb your work. You can lengthen the start delay
in the [settings](settings.md#when-to-scan).

## Check that it works

1. **Right-click** the tray icon → **Check for compromised packages now**.
   You always get feedback, also when nothing was found.
2. **Left-click** the tray icon → the [scan history](scan-history.md) opens. The new scan is on top, one line per scanner.
3. A line with a ❌ means a scanner could not run; select it to read why
   (see [Troubleshooting](troubleshooting.md)).

## First recommended settings

- 🟢 Keep the defaults if you are unsure: `aur-malware-check` and the community blocklist are on.
- 🧪 `aur-scan` is **off by default** because its heuristics produce false positives. Switch it on if you want deeper
  analysis, and keep the *community false-positive list* on.
- 🦠 Want binary scans? → [Set up ClamAV](setup-clamav.md), then enable the triggers you like in
  [Settings → Binary scan](settings.md#binary-scan-with-clamav).
- 🎮 Gaming? *Postpone automatic scans in gaming mode* is already on.

## What the app will never do

- It never removes a package on its own. Removal is a button in the [findings window](findings-window.md) and asks again.
- It never runs files from a finding. *Open files* only opens a folder in your editor or file manager. (Only if you switch
  on [fetching missing packages](scanner-lifecycle.md#-packages-that-no-helper-cache-holds) does `makepkg` run a PKGBUILD, in a sandbox, to unpack sources.)
- It never changes system files. The only root action is the removal you confirm (via polkit), see
  [How it works](how-it-works.md#-privileges).

Next: [Tray icon and notifications](tray-and-notifications.md) →
