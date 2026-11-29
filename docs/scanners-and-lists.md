# 🧪 Scanners and community lists

← [Help overview](README.md)

The detection is done by external scanners; the only matching the app does itself is against its
[community blocklist](#-community-lists). This page explains **who does what**, how reliable each part is, and how the
two community lists work.

## 🔧 The scanners

| | Scanner | Looks at | Finds | Default |
|---|---|---|---|---|
| 1️⃣ | **aur-malware-check** ([lenucksi](https://github.com/lenucksi/aur-malware-check)) | installed AUR packages, pacman log, systemd units, npm/bun caches, known IOC files | packages from **documented attack campaigns** (including the official Arch notice) | ✅ on |
| 2️⃣ | **aur-scan** ([ks-aur-scanner](https://github.com/KiefStudioMA/ks-aur-scanner)) | the PKGBUILDs and install scripts of installed AUR packages | **suspicious patterns** (heuristics) | ⬜ off |
| 3️⃣ | **Community blocklist** (this project, [`lists/`](https://github.com/ruepp-jenkins/cachyos-security-scanner/tree/master/lists)) | installed AUR packages, by name and version | **known-bad** packages reported by the community | ✅ on |
| 4️⃣ | **ClamAV** ([clamav.net](https://www.clamav.net/)) | binaries in the paths you configure | **known malware signatures** | on request / optional |

Choosing what to run: the app **only runs what is enabled** in the [settings](settings.md#aur-scanners). Each enabled
scanner gets its own entry in the [history](scan-history.md).

### How they differ in practice

| Property | aur-malware-check | aur-scan | blocklist | ClamAV |
|---|---|---|---|---|
| Finds **new**, unknown attacks | ❌ | ✅ (sometimes) | ❌ | ❌ (signatures only) |
| False positives | very few | **more** | very few | few |
| Needs | Python 3.14+, git | git + Rust (or the AUR package `aur-scanner`) | nothing | `clamav`, running `clamd` |
| Runs | with every package scan | with every package scan | with every package scan | on request / schedule |

A good default is to keep 1 and 3 on. Switch 2 on if you want deeper (and noisier) analysis.

### How the app keeps them up to date

*(Short version – the full procedure with all commands is in [Scanner lifecycle](scanner-lifecycle.md).)*

- The scanner programs are fetched with `git` into `~/.local/share/cachy-security-scanner/vendor/` and updated with
  `git` before a scan (setting *Update scanner sources before each scan*): `aur-malware-check` by `git pull`,
  `aur-scan` by switching to its newest stable release.
- A **broken checkout** is detected (`git fsck`) and deleted and cloned again.
- `aur-scan` is compiled with `cargo` when it changed. If the AUR package `aur-scanner` is installed, that binary is used.
- If something cannot be set up, you get an **error entry** in the history – never silence.
- `aur-scan` only sees packages in your AUR helper's cache, unless you let the app
  [fetch the missing ones](scanner-lifecycle.md#-packages-that-no-helper-cache-holds).

## 📋 Community lists

Two small lists are maintained in this repository, in [`lists/`](https://github.com/ruepp-jenkins/cachyos-security-scanner/tree/master/lists):

| List | File | Effect |
|---|---|---|
| **Blocklist** | `blocklist_aur.json` | package + version that are known to be malicious or compromised → **critical** finding |
| **False positives** | `false-positives_aur-scan.json` | known harmless `aur-scan` findings for an exact version → **hidden** (only with `aur-scan` on) |

Each entry records **who** reported it, **when**, **why**, and an optional description.

### Why you can trust them (or not)

- Every list is **signed** by the maintainer. The app verifies the signature on download *and* again every time it loads
  the list; a list that fails the check is ignored (nothing flagged, nothing hidden).
- A list can only **add a finding** (blocklist) or **hide a specific finding** (false positives). It cannot run anything.
- The false-positive list hides only for the **exact version** listed; after an update the finding is reported again.
- Every hidden finding is **noted in the scan log** with reason, author and date.
- You can switch each list off in the [settings](settings.md#community-lists).

### When they are downloaded

The app checks at app start, before every scan and hourly whether a list changed, and downloads it only then
([details](settings.md#community-lists)). The settings
dialog shows the status of each list and the reason if a download failed, and its *Refresh lists* button downloads both lists at once.

### 📣 Reporting a false positive or a malicious package

You can report directly from the app. Every form also gets a *Versions* block (app version and commit, scanner and
ClamAV versions, state of the lists; no file paths), which you can edit or remove before you submit; issues are public.
Each button opens the matching form on GitHub in your browser, prefilled with the
package, version and rule code (you need a GitHub account; the app sends nothing itself):

| Where | Button | Opens |
|---|---|---|
| [Findings window](findings-window.md), per entry | **Report false positive** (faint green) / **Report malicious** (faint red) | the *false positive* form for that package, version and rule, or the *blocklist* form for that package |
| [Scan history](scan-history.md), bottom | **Report false positive** / **Report malicious package** | the matching form, prefilled from the first package of the selected scan |
| Tray menu | **Report a problem…** | a small window: *False positive*, *Malicious package* or *Program error* (no package filled in; each has the *Versions* block, a program error also the app version) |

You can also open an issue by hand with the matching form (**False positive**, **Blocklist** or **Program error**):
[github.com/ruepp-jenkins/cachyos-security-scanner/issues](https://github.com/ruepp-jenkins/cachyos-security-scanner/issues/new/choose).
Check the package yourself first and remove your user name from any log you paste (it appears in file paths).
Entries are reviewed before they go into a list; the format and rules are in [`lists/README.md`](https://github.com/ruepp-jenkins/cachyos-security-scanner/blob/master/lists/README.md).

## 🧯 Limits

- None of these tools can prove that a package is safe. A clean result means "nothing known or suspicious was found".
- Heuristics (`aur-scan`) can flag harmless packages, especially large installers or packages that download sources.
- The app trusts the scanners' output as far as it can parse it; if a tool changes its output format, an update of the
  adapter may be needed.
- The authors of the scanners are independent from this app. Questions about *what* a rule means belong in their projects.
