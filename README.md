<p align="center">
  <img src="src/aur_auto_scanner/icons/aur-auto-scanner.svg" alt="" width="112" height="112">
</p>

<h1 align="center">AUR Auto Scanner</h1>

<p align="center">
  <a href="https://github.com/ruepp-jenkins/aur-auto-scanner/actions/workflows/ci.yml"><img src="https://github.com/ruepp-jenkins/aur-auto-scanner/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI status"></a>
  <a href="https://github.com/ruepp-jenkins/aur-auto-scanner/actions/workflows/release.yml"><img src="https://github.com/ruepp-jenkins/aur-auto-scanner/actions/workflows/release.yml/badge.svg?event=release" alt="Release build status"></a>
</p>

**⚠️ This is an independent community project.** It is not affiliated with, endorsed by or otherwise connected to
CachyOS, Arch Linux, the AUR (Arch User Repository), or any of the projects whose tools it runs or whose names it
mentions. All names and trademarks belong to their owners.

> **The scanners are not part of this project.** The detection work is done by independent projects:
> [**aur-malware-check**](https://github.com/lenucksi/aur-malware-check) by lenucksi, [**ks-aur-scanner**](https://github.com/KiefStudioMA/ks-aur-scanner) (`aur-scan`) by KiefStudioMA and
> [**ClamAV**](https://www.clamav.net/) by Cisco Talos. **Thank you** to their authors and contributors for making their
> tools available to everyone. Details [below](#which-projects-do-the-aur-scans).

It was called *CachyOS Security Scanner* before. **Coming from that version? It cannot update itself:** [install the new package once by hand](docs/updates.md#-coming-from-cachyos-security-scanner).

Tray app for CachyOS/Arch desktops. It runs in the background, scans on a schedule, and shows a
notification when something is found. It only provides the UI and scheduling; detection is done by
external tools. Removal of flagged packages is optional and always needs your click. Each scanner has its own options in the settings, including validated extra arguments.

## Which projects do the AUR scans?

The AUR scans are done by these independent open-source projects; this app runs them, keeps them up to date and shows
their results. All credit for the detection goes to their authors. The only matching the app does itself is against the
project's own [community blocklist](docs/scanners-and-lists.md#-community-lists).

| Project | Repository | What it does | License |
|---|---|---|---|
| **aur-malware-check** | [lenucksi/aur-malware-check](https://github.com/lenucksi/aur-malware-check) | Checks installed AUR packages (and IOC files, pacman log, caches) against lists of packages compromised in known attack campaigns. | GPL-3.0 |
| **ks-aur-scanner** (`aur-scan`) | [KiefStudioMA/ks-aur-scanner](https://github.com/KiefStudioMA/ks-aur-scanner) | Heuristic analysis of the PKGBUILDs and install scripts of installed AUR packages (off by default). Optionally the app [fetches and unpacks packages no helper cache holds](docs/scanner-lifecycle.md#-packages-that-no-helper-cache-holds). | GPL-3.0-or-later |
| **ClamAV** (binary scan, on request or scheduled) | [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav) · [clamav.net](https://www.clamav.net/) | Antivirus engine (`clamdscan` / `clamd`) for scanning installed binaries. | GPL-2.0 |

The two [community lists](lists/) (blocklist, false positives) are maintained in this repository.
These tools are separate programs with their own licenses; this app starts them as external processes and does not
include their code.

## How the scanners are installed and kept up to date

You do not install the AUR scanners yourself; the app does it, in your home folder (`~/.local/share/aur-auto-scanner/vendor/`), without root rights.

| Step | What happens |
|---|---|
| **First scan** | `git clone --depth 1` of **aur-malware-check**. For **aur-scan** (if you enable it) the app clones the repository and builds it once with Rust (`cargo`). If you already installed `aur-scanner` from the AUR, that binary is used instead. |
| **Before every scan** | `git pull --ff-only` on aur-malware-check; aur-scan is switched to its newest stable release (setting *Update scanner sources before each scan*) and rebuilt only when that changed. |
| **Broken checkout** | detected with `git fsck`, deleted and cloned again automatically. |
| **Cannot be set up** | (no `git`, no Rust, Python too old, no network) the scan shows an **error** in the history and a ❌ tray icon. It never reports "clean" for a scanner that did not run. |
| **Community lists** | downloaded as signed files from this repository's releases checked at start, before every scan and hourly, downloaded when changed; verified before use. |

Everything runs with low CPU/I/O priority. Details and the exact commands: **[Scanner lifecycle](docs/scanner-lifecycle.md)**; see also [Scanners and community lists](docs/scanners-and-lists.md), [Requirements](docs/setup-requirements.md), [How it works](docs/how-it-works.md).

Note: the scanners are third-party code that is downloaded from GitHub and run as your user; they are not signature-checked by this app (only the app's own updates and the community lists are). See the trust table in [How it works](docs/how-it-works.md#-trust-and-verification).

## Screenshots

| | |
|---|---|
| **Tray menu**<br>![Tray menu](docs/screenshots/tray-menu.png) | **Notification**<br>![Notification when something is found](docs/screenshots/notification.png) |
| **Findings window**<br>![Findings window](docs/screenshots/findings.png) | **With details**<br>![Findings window with details](docs/screenshots/findings-details.png) |

_The tray menu and the findings window show made-up example data (KDE Breeze Dark, without window title bars); the notification is from an earlier version (title updated to the new name) and looks like your desktop's notifications._

## Install (CachyOS / Arch)

1. Open the [Releases page](https://github.com/ruepp-jenkins/aur-auto-scanner/releases) and pick the
   newest release.
2. Under **Assets**, download `aur-auto-scanner.pkg.tar.zst`.
3. Open a terminal in the download folder and install it with pacman:

       sudo pacman -U aur-auto-scanner.pkg.tar.zst

pacman pulls in the dependencies (see the `PKGBUILD`).

4. Start "AUR Auto Scanner" from the application menu. A short
   [welcome tour](docs/getting-started.md#-the-welcome-tour) introduces the scanners and lets you choose the basics.

A second tray icon shows later versions; you install them with one click and your password
([Updates](docs/updates.md)). Remove with `sudo pacman -Rns aur-auto-scanner`.

If a release has no `.pkg.tar.zst` asset, you can build it yourself: download the `PKGBUILD` from the same
release into an empty directory and run `makepkg -si`.

## What it does

- Sits in the system tray, scans on a schedule, after package installs/updates and on request, and notifies you when
  something is found. Nothing is removed without your click and confirmation.
- Runs the scanners above with low priority, keeps them up to date by itself and shows each scanner's result separately in the scan history.
- One findings window, kept current by later scans, lets you open the files behind an entry in your editor, accept an entry
  for one software version or (if you wish) remove the package. Repeated scans with the same result stay quiet.
- An *About* window shows versions, paths and the state of scanners and lists; reports to the project are prefilled with them.
- Two signed community lists (known malicious packages, known false positives) are maintained in [`lists/`](lists/); proposals are welcome.
- Shows quietly when a new version exists; a click installs its signed pacman package in a terminal.

## 📖 Help

The full help starts at **[docs/README.md](docs/README.md)**; the tray entry **Help** opens it for your version.

| | |
|---|---|
| 🚀 [Getting started](docs/getting-started.md) | 🔔 [Tray icon and notifications](docs/tray-and-notifications.md) |
| 📜 [Scan history](docs/scan-history.md) | 🔎 [Findings window](docs/findings-window.md) |
| ⚙️ [Settings reference](docs/settings.md) | 🧪 [Scanners and community lists](docs/scanners-and-lists.md) |
| 🦠 [Set up ClamAV](docs/setup-clamav.md) | 🧰 [Requirements](docs/setup-requirements.md) |
| 🔄 [Updates](docs/updates.md) | 🔁 [Scanner lifecycle](docs/scanner-lifecycle.md) |
| 🩹 [Troubleshooting](docs/troubleshooting.md) | 🧩 [AUR helpers](docs/aur-helpers.md) |
| 🔬 [How it works (files, network, privileges)](docs/how-it-works.md) | 🏗️ [Maintainer notes](docs/maintainers.md) |

## License and disclaimer

Released under the [MIT License](LICENSE): everyone may use, copy, modify and distribute it, free of charge. It comes
**without any warranty and without liability** of the author(s) (see `LICENSE`).

This is a helper, not a guarantee. It can miss malicious packages and it can report harmless ones; a clean result does
not prove that your system is safe, and the tools it relies on have their own limits. You are responsible for what you
install and remove. Review findings yourself before acting on them.
