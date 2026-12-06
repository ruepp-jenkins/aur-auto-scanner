# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A PySide6 tray app for CachyOS/Arch that **orchestrates external scanners** (aur-malware-check, aur-scan, ClamAV, a signed community blocklist) and shows their results. It contains no detection logic of its own. Python 3.12+, only dependency PySide6, stdlib `unittest`.

## Commands

```bash
python3 -m unittest discover -s tests                      # core tests; GUI tests are skipped without PySide6
python3 -m unittest tests.test_core.SchedulerTest          # one class (or ...SchedulerTest.test_name for one test)
QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -v   # incl. GUI tests (needs PySide6 + Qt libs)
PYTHONPATH=src python3 -m aur_auto_scanner                        # run the app (needs PySide6 and a tray)
PYTHONPATH=src python3 -m aur_auto_scanner.signedlist validate lists/*.json   # what CI runs on the community lists
```

- PySide6 is usually **not installed** in the dev container, so GUI code (`app.py`, `*_dialog.py`) is often only compile-checked locally; CI (`.github/workflows/ci.yml`) is what runs `tests/test_gui.py`. When Docker works, build a throwaway `python:3.12-slim` image with PySide6 + `libgl1 libegl1 libxkbcommon0 libfontconfig1 libdbus-1-3` (use `--network host` for the build, apt hangs otherwise).
- `release.yml` runs the tests **without** PySide6, so GUI tests are skipped there.
- There is no linter configured.

## Architecture (the parts that span several files)

**Process model.** `/usr/bin/aur-auto-scanner` (`data/`, `python -I`) → `bootstrap.main()`, a stdlib-only supervisor that runs the app from `/usr/lib/aur-auto-scanner/` as a child with `-I` and restarts itself (`execv`) on exit code 75. `app.main()` takes a single-instance `flock` (`singleton.py`) and builds `app.Tray`, which owns all timers and dialogs.

**Scan flow.** Triggers (start, pacman hook, interval, tray click) → `Tray.scan()` → worker thread (`_Job` on `QThreadPool`) → `engine.run_scan()` → for each *enabled* scanner (`engine.enabled_scanners`): `update()` (git clone/pull, cargo build) then `scan()` → `engine.Report` → `history.record()` (one JSON file per scanner) → `Tray._finished()` sets the tray icon (`Report.icon_status`), notifies (`notify.py`, `notify-send`) and opens or updates the single `FindingsDialog`. Automatic scans stay quiet when nothing is new (`engine.finding_key`); `engine.merge_findings` keeps the findings of a scanner that failed. Settings are re-read from disk before each scan (`_reload_settings`). Only one package scan at a time; a package change during a scan queues one more.

**Scanners** (`scanners/`): subclass `base.Scanner` (`available`, `update`, `scan` → `ScanResult` with `Finding`s). A scanner that cannot be set up or run must return an `ERROR` result, never "clean". All subprocesses go through `base.run()` (no shell; `low_priority=True` prefixes `nice`/`ionice`). Upstream repos are managed by `vendor.py` (shallow clone, `git fsck` health check, `pull --ff-only`, re-clone on trouble; a working checkout is only replaced after the new one was downloaded; update steps are reported with `Scanner.log_update()` and end up in the history; `ensure_release()` keeps aur-scan on the newest stable release tag instead of the default branch; deletion is restricted to the vendor root). `aur-scan system` prints details only for critical findings, so `aur_scan.py` also reads the high counts, `IOC ALERT`, `Errors:` and `Skipped:` blocks; none of these may turn into "clean". The rules behind a high count are read with `aur-scan scan <cache dir> --format json` (`find_pkg_dir` mirrors the cache list of `aur-scan system`; keep it in step when aur-scan is updated). `fetch_missing.py` (opt-in) fetches packages no helper cache has: `makepkg` only ever runs inside bubblewrap, git never runs in the sandbox-writable `work/` folder, and nothing from that folder may remove a finding or set a version. ClamAV is separate from the package scanners: terminal scan on request, or `clamd.run_background()` for scheduled scans; its exit code is interpreted in `clamd.interpret()` (exit 2 with `Infected files: 0` is a clean scan).

**Gaming mode** only postpones (`deferred.py`, persisted; `Tray._run_deferred` polls): processes can be imitated, so a waiting scan runs after `deferred.MAX_WAIT_S` at the latest. An entry is dropped only when a scan that covers it has finished (binary: succeeded). Battery skips are not caught up.

**Signed lists.** `signedlist.py` downloads a JSON list + SSH signature from the `lists` release, verifies it with `ssh-keygen -Y verify` against the key embedded in `updater.SIGNER_PUBKEY` (one namespace per list), and caches it in `~/.cache/aur-auto-scanner/`. Lists are checked at start, before every scan and hourly with a conditional request (ETag), so only a changed list is transferred. `blocklist.py` / `fplist.py` hold list-specific validation and matching. The false-positive list only hides `aur-scan` findings for the exact scanned PKGBUILD version (taken from `.SRCINFO`, see `ignores.py`).

**Scheduling.** Pure functions in `scheduler.py` (testable without Qt) decide delays and "binary scan due" (package scans have a wait but no minimum gap: every change must be scanned); `Tray` wires them to timers. Binary-scan timing is persisted in two state files (`binary-last-scan` = last attempt, `binary-last-success`). Background binary scans are one process at a time: an event trigger cancels the running one (`clamd.cancel_background`) and restarts (`Tray._binary_next`); `Tray._refresh_tray` shows the blue icon while any scan runs.

**Version & updates.** The version in git is always `0.0.0`; the release tag is the source of truth (`scripts/set-version.sh` stamps it in CI). Only pacman holds the program: `updater.py` checks (GitHub hosts only). A new version shows as notification (once), second tray icon and menu entry, never as a window (the maintainer's decision); a click opens `update_cli.py` in a terminal, which downloads, checks the signature, unpacks the package next to the release's `PKGBUILD` and lets aur-scan read both (`update_check.py`; aur-malware-check cannot scan a folder), asks yes / no (default) / open (open asks again), shows each step and the command, and runs `install_update.py` as root (stdlib only, checks its own copy; the app never installs anything), and the app restarts when `pacman -Q` changed. `updater.mode()` is `package` or `source`. Pre-releases are opt-in (`update_prereleases`). `updater.docs_url()` builds the Help links from the running version's tag.

**Version lines.** `install_update.MAX_LINE` is the newest (major, minor) a version may update to; `updater.latest_release` and the root helper enforce it. Leaving a line needs a *stepping release* of the old line that raises it, published as a normal release before the new line (`scripts/check-release-line.py` guards the workflow; procedure in `docs/maintainers.md`, "Version lines"). Never raise it for any other reason, and remind the user of the procedure before a minor/major release.

**Legacy names, do not remove.** `cachy-security-scanner` is still needed in: the community lists' signature namespaces,
the timer name `cachy-sec-clamd`, `migrate.py` and `singleton` (data and lock of older installations; a new place written
there also belongs in `reset.py`), and until 0.3.0 the launcher link in the `PKGBUILD`. Never delete the release and tag
`v0.2.8`: older installations update through it. Do not describe the former name in README or `docs/` (maintainer's
decision). `bootstrap.py` and `install_update.py` must not import the rest of the app.

**When preparing 0.3.0, read `TODO-0.3.0.md` first** and remind the user of it: a stepping release of 0.2 with
`MAX_LINE = (0, 3)` has to be published before; 0.2.6, 0.2.8 and (through 0.2.8) older installations jump to 0.3.x
directly, so removing the legacy parts has consequences for them (listed there with what must stay). Delete the file
once 0.3.0 is done.

**Notifications & tray.** `notify.py` runs `notify-send`; clickable ones (`--action … --wait`, one helper thread each, max 10) open the history with the matching entry selected (`Tray._click_to`, `SELECTORS`, `HistoryDialog.select_latest`). The tray icon is the colour of the last result (`Report.icon_status`) but the blue app icon while any scan runs (`Tray._refresh_tray`); menu entries use theme icons.

**Welcome tour.** `tour_dialog.py` (first start, `tour_done`; again via the button in the settings). It and the settings dialog are never open together (both write the settings). On a new installation `Tray._holding` (kept over restarts by the `tour-pending` marker) keeps automatic scans back until the tour closes and `_release_held` catches them up; existing installations keep scanning. The AUR helper hint waits for the tour. `RECOMMENDED` holds the per-scanner recommendations shown before applying; the tour's texts state behaviour (gaming mode, risks), so update them with it.

**Reset.** `reset.py` lists and deletes everything the app keeps in the home folder; `app.main` runs it after the event loop has ended. A new place the app writes to must be added there, to `reset_confirm.text()` and to the Reset section of `docs/troubleshooting.md`.

**About window.** `about.py` (no Qt) collects versions, paths and states, read-only; `about_dialog.py` shows them. `about.report_summary` is the *Versions* block of the report links: no paths in it.

**Reporting.** `report.py` builds links to this repo's issue forms (`.github/ISSUE_TEMPLATE/*.yml`; query parameters must equal the form field ids) and only opens them in the browser, never sending anything; only short facts go into the URL (including the versions block from `about.report_summary`, built in a background thread), never log text or paths. Buttons (faint green = false positive, faint red = malicious, styles in `report.py`): findings window (per entry), history window, tray *Report a problem…* (`report_dialog.py`). Renaming a form field id means changing `report.py`.

**AUR helpers.** `helpers.py` detects installed helpers (`shutil.which`), reads yay's `keepSrc` (`yay -P -g`) and, only on a click, runs `yay --keepsrc --save`; `helper_dialog.py` is the start-up hint (`Tray.check_helpers`, setting `warn_other_aur_helper`). paru is the supported helper, yay is experimental; the app never changes a helper's configuration by itself.

**Options.** Per-scanner choices and validated extra arguments live in `scanopts.py` (specs, command-line builders, denylists) and are edited in `options_dialog.py` (opened by the *Options…* buttons of `settings_dialog.py`); the scanners build their commands from them.

**Website.** The docs are also published with Jekyll/GitHub Pages (`_config.yml`, theme in `_config.yml`, `_includes/head-custom.html` loads Mermaid). Pages always serves `master`; the app's Help links point at the *tag* on GitHub instead.

## Conventions that are easy to break

- **Keep the documentation in sync with every change.** Whenever behaviour, a setting (key, default, label), a menu entry, a notification, a command the app runs, a file it writes or a default changes, update the matching pages in `docs/` in the same commit: `settings.md` (every setting and its default), `tray-and-notifications.md`, `scan-history.md`, `scanner-lifecycle.md` (commands, exit codes), `how-it-works.md` (files, programs, network, privileges, runtime behaviour), `setup-*.md`, `troubleshooting.md`, plus the root `README.md` and this file when the overview or the architecture changes. Then re-check links/anchors and the table rules below. Do not finish a change without asking: "which help page describes this?"
- **Always propose the documentation update, unasked.** For every change, also small ones, either update the pages in the same commit or, if you do not (the user wants only code, or you are only proposing a change), say which pages need what. The final answer names the pages that were changed, or states why none had to be. For a new feature also check the statements about what the app does *not* do (network hosts, running package code, root, files written, what is sent): they go stale silently. Compare new notification titles and dialog labels literally with the docs.
- **Security tool, no throttling of checks:** never add a minimum gap or rate limit that can skip scanning a newly installed package (a good scan followed by a bad install must still be scanned). Debounce waits are fine; if a scan is running, queue/replace it instead of dropping the trigger.
- **Markdown must render in both GitHub and Jekyll (kramdown):** an empty line before every table, list and quote (also directly after a heading); no raw `{{`/`{%`; use ` ```mermaid ` for diagrams; links to files outside `docs/` are absolute GitHub URLs.

- **Language:** all code, UI strings and docs are **English**, even when the conversation is in German.
- **Every `Settings` field must be documented in `docs/settings.md`** (by its key); `test_every_setting_is_documented` fails otherwise. Bump `Settings.schema` and add a migration in `Settings.load()` when a default changes meaning (saved files contain every field, so a new default would otherwise never apply); add a test for the migration.
- **Qt attribute shadowing:** never name a widget attribute like a Qt member (`accepted`, `scroll`, …); it silently replaces the signal/method. A GUI test guards the dialogs.
- **Never silence setup problems:** surface them as `ERROR` results/notifications. Only scanners enabled in the settings may run.
- **Scanner options** (`scanopts.py`, `options_dialog.py`): user-supplied extra arguments must go through `scanopts.parse_extra` (options only, no shell characters, per-scanner denylist incl. anything that removes/moves/writes files). Never pass them to a shell or build commands from them elsewhere.
- **Removal is always user-confirmed** (`remove.py`, `pkexec pacman -Rns`); "Open files" opens a *folder* and never executes anything.
- **Help pages** live in `docs/` (start at `docs/README.md`); keep relative links and anchors valid when editing (GitHub anchors: lowercase, emoji dropped, e.g. `#-the-pacman-hook`). Do not put the EICAR test string or other antivirus test signatures anywhere in the repo.
- **Privacy:** the maintainer's real name/username must not appear in files or git history (screenshots were redacted). One exception, requested by the maintainer: the copyright line of the *About* window (`about.COPYRIGHT`); do not use the name anywhere else (tests refer to the constant).
- **Commits:** commit after each change, **without** a `Co-Authored-By` line. Do not push unless asked.
