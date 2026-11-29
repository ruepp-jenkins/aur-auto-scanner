# 🔬 How it works – transparency for technical readers

← [Help overview](README.md)

This page states exactly **what the app does on your machine**: which files it writes, which programs it starts, which
servers it contacts and which privileges it uses. If something here is wrong, that is a bug – please open an issue.

## 🧩 Overview

| Property | Value |
|---|---|
| Language / UI | Python 3.12+, PySide6 (Qt 6) |
| Process model | one user-level process per login session (single-instance lock), no daemon, no root service |
| Role | **orchestrator and UI** – it does not contain detection logic |
| Detection | external programs, started as separate processes (see below) |
| Network | the app's own downloads: only GitHub; with the opt-in for missing packages also the AUR and the packages' sources (see below); no telemetry, no account |
| Root rights | only after your confirmation and password (removing a package, installing an update), plus one `touch` in a pacman hook |
| License | MIT; the scanners keep their own licenses and are **not bundled** |

```mermaid
flowchart TB
    subgraph user["your login session (unprivileged)"]
      direction TB
      A["aur-auto-scanner<br/>(launcher/supervisor)"] --> B["python -I<br/>(tray app)"]
      B -->|"QThreadPool jobs"| C["scanner processes<br/>nice 19 / ionice"]
      B --> N["notify-send"]
      B --> O["editor / xdg-open<br/>(Open files)"]
    end
    H["pacman hook (root)<br/>touch trigger file"] -.->|"file watcher"| B
    B -.->|"pkexec pacman -Rns<br/>(only after your confirmation)"| P["pacman (root via polkit)"]
    B -->|"HTTPS / git"| G[("GitHub")]
    B -.->|"app update<br/>(you, with sudo)"| I["install-update + pacman -U (root)"]
    B -.->|"only with aur_scan_fetch_missing"| U[("AUR and package sources")]
```

## 📁 Files the app writes

All paths follow the XDG standard; the defaults are shown.

### Configuration – `~/.config/aur-auto-scanner/`

| File | Content |
|---|---|
| `settings.json` | all [settings](settings.md); plain JSON, editable while the app is closed. Written when you save the settings or close the welcome tour |
| `tour-pending` | empty marker on a new installation until the welcome tour is closed; automatic scans wait while it exists |
| `ignored_findings.json` | entries you accepted with *Ignore* (package + version + rule) |

### Data – `~/.local/share/aur-auto-scanner/`

| Path | Content |
|---|---|
| `history/` | the [scan history](scan-history.md): `*.json` per scanner and scan, `*-binaries.log` |
| `vendor/aur-malware-check/` | `git clone --depth 1` of the scanner |
| `vendor/ks-aur-scanner/` | clone of `aur-scan` and its Rust build output (`target/`), only if `aur-scan` is not installed from the AUR |
| `deferred-scans.json` | automatic scans that wait for the end of a game: which kind, why and since when |
| `binary-last-scan`, `binary-last-success` | timestamps of the last ClamAV scan attempt and the last one that ran to a result (used to schedule the next) |

### Cache – `~/.cache/aur-auto-scanner/`

| Content | Notes |
|---|---|
| the two community lists and their signatures, their version tags (ETag), small status markers | replaced only by a verified download |
| `aur/repo/`, `aur/work/`, `aur/state/` | only with `aur_scan_fetch_missing`: AUR repositories, unpacked sources (can be large) and what was found in them |
| `update/` | the downloaded package and signature of an update you started |

### Other places

| Path | Content |
|---|---|
| `$XDG_RUNTIME_DIR/aur-auto-scanner.lock` | single-instance lock (an `flock`; the kernel releases it, no stale lock is possible). Fallback `~/.cache/aur-auto-scanner/instance.lock` |
| `~/.config/autostart/aur-auto-scanner.desktop` | autostart entry; with autostart off a `Hidden=true` override |
| `~/.config/systemd/user/cachy-sec-clamd.{service,timer}` | **only** if you created the timer in an older version; the app no longer creates it |

### Installed by the package (root, via pacman)

| Path | Purpose |
|---|---|
| `/usr/lib/aur-auto-scanner/` and `/usr/bin/aur-auto-scanner` | the program, and `install-update` |
| `/usr/share/libalpm/hooks/aur-auto-scanner.hook` | the [pacman hook](setup-requirements.md#-the-pacman-hook) |
| `/usr/lib/tmpfiles.d/aur-auto-scanner.conf` | creates `/var/lib/aur-auto-scanner/` and the trigger file |
| `/var/lib/aur-auto-scanner/trigger` | empty file whose modification time the hook updates |
| `/etc/xdg/autostart/aur-auto-scanner.desktop`, `/usr/share/applications/…`, `/usr/share/icons/hicolor/scalable/apps/…` | autostart entry, menu entry, icon |
| `/usr/share/licenses/aur-auto-scanner/LICENSE` | license |

The app writes **nothing** outside these places, except what the external tools do on their own (below). *Reset
everything…* in the settings [deletes what is in your home folder](troubleshooting.md#-reset) again.

## 👀 What the app reads

| Source | Why |
|---|---|
| `/proc/*/comm`, `/proc/<pid>/cmdline` | detect gaming mode (names such as `gamescope` or starting with `lutris-wrapper`; for processes called `reaper` the arguments are read to see whether it is Steam starting a game; if `gamemoded` runs, `gamemoded -s` is asked whether it is in use); nothing else is read from processes |
| `/sys/class/power_supply/*` | detect battery operation |
| output of `pacman -Qm` | list of foreign (AUR) packages with versions for the blocklist and for version binding |
| `.SRCINFO` next to a scanned PKGBUILD (AUR helper cache, e.g. `~/.cache/yay/<pkg>`, `~/.cache/paru/…`) | the version that was actually scanned |
| the scanners' output | parsed into findings |
| the trigger file `/var/lib/aur-auto-scanner/trigger` (mtime) | start a scan after a pacman transaction |
| `/var/lib/pacman/local/<package>/desc` | only with `aur_scan_fetch_missing`: which AUR repository a package comes from |
| dates of the scanners' definition files, `git log` of the checkouts | the *About* window |

The scanners themselves read more, according to their own documentation: `aur-malware-check` looks at the pacman log,
systemd units, package-manager caches and known indicator files; `aur-scan` reads PKGBUILDs and install scripts of installed
AUR packages; ClamAV reads the files in the paths you configure. See [Scanners](scanners-and-lists.md).

## ⚙️ Programs the app starts

The lifecycle of the scanners (sources, health check, update, exact invocation, exit codes) has its own page: [Scanner lifecycle](scanner-lifecycle.md).

No shell is ever used (`shell=False`, argument lists); paths are passed as single arguments. The commands below show the defaults; the *Options…* buttons in the settings can add [scanner options](settings.md#scanner-options). Extra arguments typed there are checked first (options only, no shell characters, nothing that removes, moves or writes files) and the options in use are written at the top of the scan log.

| Program | When | Purpose |
|---|---|---|
| `git clone --depth 1`, `git pull --ff-only`, `git fsck`, `git rev-parse` | before scans | install / update / verify the scanner checkouts |
| `git ls-remote`, `git clone --branch`, `git fetch`, `git checkout` (release tags) | before scans, `aur-scan` on | follow the newest `aur-scan` release |
| `cargo build --release --locked -p aur-scanner-cli` | when `aur-scan` is on and its source changed | build `aur-scan` |
| `python3.x -m aur_check --refresh-campaigns --list-campaigns` | before scans | refresh the campaign definitions |
| `aur-scan --version`, `aur-scan ioc` | before scans, `aur-scan` on; *About* window | version and indicator date |
| `clamdscan --version` | binary scan; *About* window | engine and signature version |
| `python3.x -m aur_check --json` | package scan | `aur-malware-check` |
| `aur-scan --no-color system --fail-on high` | package scan, `aur-scan` on | `aur-scan` |
| `aur-scan --no-color scan <cache folder> --format json` | package with findings `system` only counts | name them |
| `git clone`/`fetch`/`log`/`show`/`archive` (AUR repository) | `aur_scan_fetch_missing` on, package in no helper cache | fetch its files |
| `bwrap … makepkg --nobuild --nodeps --holdver` | the same, after a first scan of the files | download, extract and prepare the sources, sandboxed |
| `gamemoded -s` | automatic scans while the GameMode daemon runs | is GameMode in use right now? |
| `pacman -Qm` | package scan, blocklist | list AUR packages |
| `yay -P -g` | at start, only if `yay` is installed | reads yay's configuration (the `keepSrc` option) for the [AUR helper hint](aur-helpers.md) |
| `yay --keepsrc --save` | only when you click *Set up yay* in that hint | changes yay's configuration; no root |
| `clamdscan --fdpass -i -- <paths>` | binary scan | ClamAV client; terminal on request, background when scheduled |
| `nice -n 19`, `ionice -c 2 -n 7` | in front of the heavy commands above | low priority (setting) |
| `ssh-keygen -Y verify` | updates and lists | signature check |
| `pacman -Q aur-auto-scanner` | updates | which version is installed |
| `git log -1` (own checkouts) | *About* window, report versions | commit and date |
| `aur-scan --version`, `aur-scan ioc`, `clamdscan --version` | also at start and after each scan | the *Versions* block of the report links (kept in memory, nothing is sent) |
| `notify-send` | notifications. For clickable ones (findings, errors) with `--action=… --wait`, which keeps one short-lived helper process per open notification (at most 10) until it is clicked or dismissed | |
| editor of your choice / `xdg-open` | *Open files*, *Open folder* | **folder path as the only argument**; never a file from a finding |
| file manager (desktop's default) | a path clicked in the *About* window | opens the folder, or the folder containing the file; never the file itself |
| a terminal emulator (`xdg-terminal-exec`, `konsole`, …) | binary scan on request | shows live output |
| `pkexec pacman -Rns --noconfirm -- <packages>` | *Remove packages…* after your confirmation | root, via polkit |
| `python -I` (the app's `update_cli`) in a terminal (`systemd-run --user --scope`) | you click the update icon or menu entry | downloads and checks the package, shows every step, then runs the next line |
| `sudo /usr/lib/aur-auto-scanner/install-update <package> <signature>` in that terminal | after the signature check | asks for your password, checks the package again and runs `pacman -U` as root |
| `systemd-run --user` | restart after an update, only if the app was not started by its launcher | start the new program on its own |
| `systemctl --user …` | only the *Remove old systemd timer* button | clean up an old timer |

Installations that were called *CachyOS Security Scanner* before: at start the installed app renames its old
`cachy-security-scanner` folders (settings, data, cache) to `aur-auto-scanner`, rewrites your autostart entry under the
new name and deletes code that versions before 0.2.0 had downloaded. Nothing under the new name is overwritten.

Environment: scanners inherit your environment. The launcher sets `AUR_AUTO_SCANNER_SUPERVISED=2` for the app process, and the installed program runs with `python -I`.

## 🌐 Network access

The app's own downloads (updates and lists) go **only to GitHub**; it refuses any other host there, including after redirects.

| Destination | Purpose | Frequency |
|---|---|---|
| `api.github.com/repos/ruepp-jenkins/aur-auto-scanner/releases` | find the newest release (pre-releases only with `update_prereleases`) | 30 s after start, then daily (if automatic updates are on), or manual check |
| `github.com/…/releases/download/vX.Y.Z/…` | the package and its signature | only after you started an update |
| `github.com/…/releases/download/lists/…` | the two community lists and their signatures | checked at start, before every scan, hourly and when you press *Refresh lists*; transferred only if changed (ETag) |
| `github.com/…/issues/new?template=…` | opened **in your browser** by the report buttons, with package, version, rule and a *Versions* block in the link; the app itself sends nothing | only when you click a report button |
| `aur.archlinux.org` | `git` fetches the repository of a package that no helper cache holds | only with `aur_scan_fetch_missing`, at package scans |
| the hosts named in such a package's `source=` | `makepkg` downloads the sources (sandboxed) | only with `aur_scan_fetch_missing`, when the package version changed |
| `github.com/lenucksi/aur-malware-check.git` | clone / pull of the scanner (done by `git`) | before scans (setting) |
| `github.com/KiefStudioMA/ks-aur-scanner.git` | release list / clone / fetch of `aur-scan` (done by `git`) | before scans, only if `aur-scan` is on and not installed from the AUR |

Further traffic comes from the external tools, not from the app: `cargo` downloads Rust crates from crates.io when it
builds `aur-scan`; `aur-malware-check` may fetch its reference lists as described in its repository; `freshclam`
updates ClamAV signatures; `aur-scan` asks the AUR when its `--rescan` option is on. Check the projects' documentation for details.

**What others see:** GitHub gets the usual request metadata (your IP address, a `User-Agent: aur-auto-scanner`
header). By default the app sends **no information about your system, your packages or your findings** anywhere. With
`aur_scan_fetch_missing` (or `--rescan`) the AUR learns which packages are asked for, and the source hosts see your IP
address, just as when you install with an AUR helper. A report reaches GitHub only when you submit the form yourself.

## 🔐 Trust and verification

| Asset | Protection |
|---|---|
| App updates | SSH signature (ed25519, namespace `aur-auto-scanner-package`) over the package, checked after the download and again by root on its own copy; only newer versions of an [allowed line](updates.md#-version-lines); public key embedded; HTTPS; GitHub hosts only, see [Updates](updates.md#-how-it-is-kept-safe) |
| Community lists | own signature namespace per list; verified on download and on every load; unverified lists are ignored; they can only add a finding (blocklist) or hide a specific finding for an exact version (false positives) |
| AUR packages fetched for scanning (opt-in) | not signature-verified; `makepkg` verifies the checksums of the PKGBUILD and runs it only inside a bubblewrap sandbox, see [the details and the risk](scanner-lifecycle.md#-packages-that-no-helper-cache-holds) |
| Scanner checkouts | fetched over HTTPS with `git`; **not** signature-verified by this app (the upstream projects are trusted at the level of their GitHub repositories). A broken checkout is deleted and cloned again |

Honest note on the last row: the scanners are third-party code that this app downloads and runs **as your user**. That is
the trade-off for always-current detection. If you do not accept it, switch the scanner off and rely on the others, or
install `aur-scan` from the AUR (`aur-scanner`) so it is built and updated by your usual process.

## 🔑 Privileges

| Action | Privilege |
|---|---|
| everything the app normally does | your user, no elevated rights |
| writing the trigger file | the **pacman hook**, as root, one `touch` on one file; it never runs a scan and never blocks pacman |
| removing packages | `pkexec` (polkit) – asks for your password, runs only `pacman -Rns --noconfirm -- <names>`; only after the confirmation, and package names are checked against a strict pattern first (anything else is refused) |
| installing an app update | `sudo` in a terminal you see – only the package `aur-auto-scanner`, signed and newer, with pacman's own confirmation |
| no `setuid` helpers, no systemd system service, nothing as root without your password | |

## 🧵 Runtime behaviour

- **Single instance:** a second start exits at once with a message. Two instances would double all timers and tray icons.
- **Scans run in worker threads** (`QThreadPool`), the UI stays responsive. Only one package scan runs at a time; a
  package change during a scan queues one more afterwards.
- **Settings are re-read from disk before every scan**; the file on disk is the source of truth.
- **Timers:** interval scan timer (if on), 10-minute check of the lists' age, daily update check, 10-minute check whether a newer package was installed, 10-minute poll for the binary
  interval, 5-second restart poll (only while an update waits), 3-second refresh (only while the history window is open).
  Otherwise the app is idle.
- **Binary scans** run in the background as one process at a time. A new trigger (package change, start, together with a package scan) **cancels** a running one (SIGTERM to the `clamdscan` client; the history shows it as skipped) and starts a fresh scan, so the newest state is always scanned. There is no minimum time between scans. The interval trigger never cancels, it waits.
- **Tray icon:** while a package scan or a background binary scan runs, the tray shows the blue app icon; afterwards the colour of the last result returns.
- **Low priority:** heavy commands are started with `nice`/`ionice` when the setting is on.
- **Skipped scans:** automatic scans are held back in gaming mode / on battery (settings). Manual scans never are. A scan
  held back by gaming mode is caught up when the game has ended, after 6 hours at the latest; one skipped on battery
  is not.
- **Failure policy:** a scanner that cannot be set up or run produces an **error entry**; the app never reports "all
  clear" when an enabled scanner did not run.

## 🧱 What the app deliberately does not do

- No detection of its own, no signature database of its own.
- No removal, quarantine or killing of anything without your explicit action. ClamAV runs without `--remove`/`--move`; those and similar options are also refused as extra arguments.
- No execution of files from a finding; no opening of single files with a default handler. The one case in which package
  code runs at all is the opt-in `aur_scan_fetch_missing`: `makepkg` runs the PKGBUILD and its `prepare()` inside a
  sandbox to unpack sources; nothing is built or installed.
- No telemetry, no crash reports, no accounts, no ads.
- No installation by itself: an app update is installed only when you start it and type your password.

## 🔎 Verify it yourself

```bash
# which files does the package own?
pacman -Ql aur-auto-scanner

# what does the app have open / which processes does it spawn during a scan?
ls -l /proc/$(pgrep -f 'python -m aur_auto_scanner')/fd
pstree -a $(pgrep -f 'python -m aur_auto_scanner')

# which hosts does it talk to? (needs strace; run for the duration of a scan)
strace -f -e trace=connect -p $(pgrep -f 'python -m aur_auto_scanner') 2>&1 | grep -v AF_UNIX

# read the code: it is small
python3 -c "import aur_auto_scanner, pathlib; print(pathlib.Path(aur_auto_scanner.__file__).parent)"
```

Source: [github.com/ruepp-jenkins/aur-auto-scanner](https://github.com/ruepp-jenkins/aur-auto-scanner).
