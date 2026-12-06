# 🩹 Troubleshooting

← [Help overview](README.md)

Start here: **left-click the tray icon** to open the [scan history](scan-history.md). A ❌ line says which scanner failed;
select it and read the log below. Most problems explain themselves there.

## 🔍 By symptom

### The tray icon does not appear

- GNOME has no tray → [install the AppIndicator extension](setup-requirements.md#-system-tray).
- Started too early in the session? The app waits up to a minute for the tray; log out and in, or start it again from the menu.
- No tray at all? The app waits up to a minute and then quits with *No system tray available* (run it from a terminal to see it).
- Already running? Only one instance runs: starting it again shows a notification *"Already running"*. Look for the icon in the
  tray's hidden-icons area.

### Nothing is scanned after the installation

On a new installation the automatic scans wait for the [welcome tour](getting-started.md#-the-welcome-tour): finish or
skip it (it may be behind other windows; tray → *Settings…* brings it to the front).

### A scan shows "skipped: gaming mode active"

It was postponed and runs when the game has ended, after 6 hours at the latest. If you are not playing, one of the
processes listed under [*Postpone automatic scans in gaming mode*](settings.md#when-to-scan) is still running, or
GameMode is still in use (`gamemoded -s`). Scans you start yourself from the tray always run.

### No notifications

- Install `libnotify` and make sure a notification daemon runs; test with `notify-send "test" "hello"`.
- Check *Do not disturb* in your desktop.
- A clean automatic scan is silent by default; see *Also notify when nothing was found*.

### A scanner shows ❌ / "not available"

| Message mentions | Meaning and fix |
|---|---|
| `git` | install git: `sudo pacman -S git` |
| `cargo` / `rust` | `aur-scan` needs Rust to be built → [Requirements](setup-requirements.md#-rust-only-for-aur-scan), or install the AUR package `aur-scanner` |
| Python 3.14 | `aur-malware-check` needs a newer Python → [Requirements](setup-requirements.md#-python-version-for-aur-malware-check) |
| network / clone failed | GitHub unreachable; it retries at the next scan |
| list / signature | the community list could not be verified; it is ignored until a good copy is downloaded (status in the settings) |

### "Scan incomplete" notifications keep coming

An enabled scanner cannot run, so the app does **not** report "clean". Fix the cause (history shows it), or switch that
scanner off in the [settings](settings.md#aur-scanners).

### The binary scan does nothing / fails

→ [Set up ClamAV](setup-clamav.md#-common-problems). Typical: `clamdscan` missing or `clamd` not running.

### A scan ends with "invalid extra arguments"

The *Extra arguments* of a scanner (*Options…* button) contain something that is not accepted, for example a shell
character or an option that could remove files. The message names the part. Open the options, fix or clear the field;
the rules are in [Scanner options](settings.md#extra-arguments). The scan does not run with invalid arguments.

### A binary scan shows as "skipped / cancelled"

A newer trigger (for example another package change) arrived while the scan ran, so the old scan was stopped and a new
one started. Look at the next entry. See [How it works](how-it-works.md#-runtime-behaviour).

### Settings seem not to be saved

Make sure you run a current version (very old versions had a bug that prevented saving). The file is
`~/.config/aur-auto-scanner/settings.json`; if saving fails, the app notifies you and keeps your choices in memory.
Check that the folder is writable and the disk is not full.

### A package is "not found in cache" / little is scanned

- `aur-scan` reads the cache of your AUR helper. The `PKGBUILD` and install scripts there are always scanned. The unpacked
  sources (`src/`) are scanned only if they exist: **yay** deletes them unless its `keepSrc` option is on, and **paru** may
  have removed them after a build. Without them the downloaded archives are listed as *not reviewed*. See [AUR helpers](aur-helpers.md).
- After switching helpers the new helper's cache is empty until it has fetched or built the package once.
- A package that was installed from your own build or a repository outside the AUR is not in any helper cache.
- The history entry names the packages `aur-scan` skipped.
- With `--rescan` (*Fetch the PKGBUILDs from the AUR again*), packages that are not in the AUR at all (for example this app, or
  software installed from a vendor's package file) answer "not found in AUR". The result stays clean and names them in its
  notes as not checked. If you installed one of them from the AUR, it may since have been removed from it: look at the package.
- The app can fetch such packages itself:
  [packages that no helper cache holds](scanner-lifecycle.md#-packages-that-no-helper-cache-holds).
- With `--rescan`, ignore rules for a version and the false-positive list cannot apply: the version `aur-scan` fetched
  is not known to the app.

### A fetched package was "NOT checked" or "only partly checked"

Only with [`aur_scan_fetch_missing`](settings.md#aur-scanners). The history entry has `missing package <name>: …` lines.

| Message mentions | Meaning |
|---|---|
| `not found in the AUR` | the package is not (or no longer) in the AUR, or was built from your own files |
| `critical finding in the repository files` | on purpose: `makepkg` is not run; check the finding first |
| `bwrap` / `makepkg` not found | install [bubblewrap](setup-requirements.md#-bubblewrap-only-for-fetching-missing-packages) |
| `prepare() failed, sources only extracted` | the package needs tools that are not installed; what could be extracted was scanned |
| `sources not unpacked: …` | download or checksum problem, or a tool for the source type is missing; a failing checksum deserves a closer look |

### "UNLISTED-HIGH" findings

`aur-scan system` only counts *high* findings; the app reads their rules and files with a second scan of the package's
cache folder. `UNLISTED-HIGH` remains for what that scan does not show: usually the history check of `system` (a package
gained risky behaviour since the last scan), or a package scanned with `--rescan`, which has no cache folder to read.
Run `aur-scan check <package>` (for the app's own build:
`~/.local/share/aur-auto-scanner/vendor/ks-aur-scanner/target/release/aur-scan check <package>`) to look at it.
**Ignore** works for this entry; the community false-positive list cannot hide it.

### A harmless package is reported

- With `aur-scan` that happens (heuristics). Use **Ignore** in the [findings window](findings-window.md#-ignore) and keep
  the *community false-positive list* on.
- Report it so others benefit: [Reporting a false positive](scanners-and-lists.md#-reporting-a-false-positive-or-a-malicious-package).

### The system feels slow during a scan

- Keep *Run scans with low priority* on (default) – also for binary scans.
- Increase *Delay after start*, lower the scan frequency, switch off *Scan after package installs/updates* if the load bothers you
  ([Settings](settings.md#when-to-scan)).
- `aur-scan` compiles Rust code the first time; install the AUR package `aur-scanner` to avoid that.
- *Download and unpack AUR packages that no helper cache holds* can download hundreds of MB the first time; switch it off if
  that is too much.
- A binary scan takes long: check the paths in the ClamAV options; `/usr/lib` and `/opt` are large and not scanned by
  default.
- ClamAV: the daemon's own priority is separate → [make it gentler](setup-clamav.md#make-clamav-gentler-optional).
- Find the cause: during the slowdown run `top` and look for `cargo`, `rustc`, `git`, `clamd`, `aur-scan`; compare the
  times with the *Started* column of the history.

### "Scan after package changes" does not trigger

- Check the hook: `ls -l /var/lib/aur-auto-scanner/trigger` – does the timestamp change after `pacman` runs?
- No hook when running from source; see [the pacman hook](setup-requirements.md#-the-pacman-hook).
- There is a short wait (*Wait after the last change*, 20 s by default); a scan is deferred, not lost.

### An update does not install, or the app does not start

If it does not start after an update, install another version's package from the releases page with `sudo pacman -U`.

→ [Updates](updates.md#if-an-update-does-not-install).

### Removal does not work

- You need polkit and an authentication agent → [Requirements](setup-requirements.md#-polkit-removing-packages).
- Check the output in the message box: pacman may refuse if other packages depend on the one you remove.

## 🧰 Collecting information for a bug report

Please include:

1. The versions: the report buttons fill them in; otherwise see tray menu → **About**.
2. The relevant history entry (select it, copy the log). Remove anything private.
3. Your desktop and how you started the app (menu / autostart / terminal).
4. When started from a terminal: its output.

Run it from a terminal to see messages directly:

```bash
aur-auto-scanner
```

Open an issue: [github.com/ruepp-jenkins/aur-auto-scanner/issues](https://github.com/ruepp-jenkins/aur-auto-scanner/issues).

## 🧹 Reset

**Everything at once:** *Settings → **Reset everything…*** (at the bottom). After your confirmation the app closes and
deletes:

- `~/.config/aur-auto-scanner/` (settings, accepted findings)
- `~/.local/share/aur-auto-scanner/` (history, scanner checkouts and builds)
- `~/.cache/aur-auto-scanner/` (community lists, fetched AUR packages, downloaded update)
- your autostart entry `~/.config/autostart/aur-auto-scanner.desktop`, and the ClamAV timer of earlier versions

The same window also shows these deletions as shell commands with a **Copy commands** button, if you rather run them
yourself: choose *Cancel*, quit the app, then paste them into a terminal.

A notification says when it is done. Start the app again from the application menu: it begins like a new installation,
with the welcome tour. **Not** touched: the installed
package and its pacman hook, AUR helper caches and their settings (for example yay's `keepSrc`), data that the scanners
or `cargo` keep in their own folders, and a log that a still open ClamAV terminal window writes afterwards. If one of
the three folders is a symbolic link, it is left alone and the notification names it.

**Only parts:** stop the app (tray → **Quit**), then remove what you want to reset:

| Reset | Command |
|---|---|
| settings only | `rm ~/.config/aur-auto-scanner/settings.json` |
| accepted findings | `rm ~/.config/aur-auto-scanner/ignored_findings.json` |
| history | *Scan history → Clear history…* or `rm ~/.local/share/aur-auto-scanner/history/*` |
| fetched AUR packages (fetched again at the next scan) | `rm -rf ~/.cache/aur-auto-scanner/aur` |
| scanner checkouts (re-cloned at the next scan) | `rm -rf ~/.local/share/aur-auto-scanner/vendor` |
| downloaded update package | `rm -rf ~/.cache/aur-auto-scanner/update` |
| everything | use *Reset everything…* (above) |
