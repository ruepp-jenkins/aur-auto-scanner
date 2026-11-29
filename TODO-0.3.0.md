# To do for v0.3.0

For maintainers. Work through it when 0.3.0 is prepared, then delete this file and update `CLAUDE.md`.

## 1. First: the stepping release (required)

The newest 0.2 releases on `master` have `MAX_LINE = (0, 2)` and never offer 0.3.x.

1. Set `MAX_LINE = (0, 3)` in `src/aur_auto_scanner/install_update.py`.
2. Publish it as a **normal** 0.2.x release from `master` and test the update to it.
3. Only then publish `v0.3.0`.

Details: "Version lines" in `docs/maintainers.md`. `scripts/check-release-line.py` stops the 0.3.0 build otherwise.

## 2. Know who arrives at 0.3.0

| Installed | Way to 0.3.0 |
|---|---|
| 0.2.4, 0.2.5, 0.2.7, 0.2.9 and later | through the stepping release |
| 0.2.6, 0.2.8 (old package name) | **directly**: they already allow 0.3 and take the newest release |
| 0.2.3 and older | 0.2.8 first, then **directly** |

So somebody can come to 0.3.0 straight from the old package name. Whatever is removed below is then missing for them.

## 3. Decide: what to remove

Each item has a price. Remove it only if that price is acceptable.

| Remove | Where | Price |
|---|---|---|
| Launcher link `/usr/bin/cachy-security-scanner` | `PKGBUILD` | 0.2.8 and older cannot restart into the new package by themselves: they report "did not start", and the app has to be started from the menu |
| Data takeover | `migrate.py` and its call in `app.main`; the old lock in `singleton.py`; the leftovers in `reset.py`; `MigrationTest` | whoever has not switched yet starts with default settings, no history and the default autostart |
| Old ClamAV timer `cachy-sec-clamd` | `clamd_schedule.py`; the button in `settings_dialog.py`; `reset.py` and `reset_confirm.py`; the rows in `docs/settings.md` and `docs/how-it-works.md`; their tests | a timer created by a very old version stays on that system |

## 4. Keep

| Keep | Why |
|---|---|
| `replaces` and `conflicts` in `PKGBUILD` | without them an old installation gets the new package **next to** the old one, and both start |
| Signature namespaces `cachy-security-scanner-fplist` and `-blocklist` | every released version verifies the community lists with them |
| The schema 12 step in `settings.py` | saved settings may still name the old program folder |
| Release and tag **`v0.2.8`** | installations up to 0.2.3 update through it |

## 5. Finish

- Run the tests and install the built package over a 0.2.x installation before publishing.
- Update the "Legacy names" and "Version lines" paragraphs in `CLAUDE.md`.
- Shorten "Installations before 0.2.0" in `docs/maintainers.md` if it no longer matters.
- Optional, on GitHub: delete releases older than `v0.2.8`. Never delete `v0.2.8` or the `lists` release.
- Delete this file and its entry in `_config.yml`.
