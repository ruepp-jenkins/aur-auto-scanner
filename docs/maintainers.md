# Maintainer notes

← [Help overview](README.md)

## Releasing

1. **One-time:** create a signing key, `ssh-keygen -t ed25519 -N "" -f release_key`. Put the public key line into
   `SIGNER_PUBKEY` in `src/aur_auto_scanner/updater.py` and `PUBKEY` in `src/aur_auto_scanner/install_update.py` (and check `GITHUB_REPO` there), and store the private key as the
   repository secret `RELEASE_SIGNING_KEY`. Keep the private key safe: if it is lost or leaked, installed versions
   cannot be moved to a new key without a manual reinstall.
2. **Nothing to bump in the code.** The version comes from the release tag. The workflow stamps it into
   `src/aur_auto_scanner/__init__.py`, `pyproject.toml` and `PKGBUILD` with `scripts/set-version.sh` (the files in git stay at `0.0.0`). The script also stamps the commit shown in the *About* window.
3. **Create a GitHub release** tagged `vX.Y.Z` (the tag must point to a commit that contains the current workflows).
   `.github/workflows/release.yml` builds the package, installs it in an Arch container, builds the tray and its windows
   there (`scripts/smoke-installed.py`) and starts it, signs it in a
   separate job and attaches `aur-auto-scanner.pkg.tar.zst`, `….pkg.tar.zst.sshsig` and the `PKGBUILD`.
4. **Pre-releases** (tick *Set as a pre-release*) reach only users who switched on *Also offer pre-releases*.
   - Do **not** turn a pre-release into a normal release later; the workflow does not run again. Publish a new version.
   - Tags stay plain numbers (`v0.2.1`, not `v0.2.1-rc1`): the workflow and the app refuse anything else.

## Version lines

Every version has a limit built in, `MAX_LINE` in `src/aur_auto_scanner/install_update.py`: the newest line (major, minor) it
may update to. The app ignores releases beyond it and `install-update` refuses them. So no installation jumps over a
line, and a change of the updater or of stored data can rely on where its users come from.

| Installed | `MAX_LINE` | Is offered |
|---|---|---|
| 0.2.0 … 0.2.8 | `(0, 2)` | the newest 0.2.x, even when 0.3.x exists |
| 0.2.9, the **stepping release** | `(0, 3)` | the newest 0.3.x |
| 0.3.x | `(0, 3)` | the newest 0.3.x |

**To move to a new line** (example 0.2 → 0.3):

1. Finish what installations need before they may go to 0.3 in a new 0.2 release, and set `MAX_LINE = (0, 3)` in it.
2. Test it (as a pre-release with a version number of its own), then publish it as a **normal** release. This is the
   stepping release. Its updater is the one that leads to 0.3, so make sure it works.
3. Publish `v0.3.0`; its code has `MAX_LINE = (0, 3)`. The workflow refuses to build it if the newest 0.2 release does
   not allow 0.3, is a pre-release or lacks the package or its signature (`scripts/check-release-line.py`).

Never raise `MAX_LINE` "just in case", and keep the stepping release published: everybody who updates late passes
through it. A `pacman -U` by hand is not limited.

### The new name (0.2 → 0.3)

0.3.0 renamed the project from *CachyOS Security Scanner* (`cachy-security-scanner`, repository
`cachyos-security-scanner`) to **AUR Auto Scanner**. In this order:

1. Rename the repository on GitHub (*Settings → General → Repository name*). GitHub redirects the old address, which
   installed copies keep using. **Never** create a repository or fork under the old name again, and keep the account name.
2. Publish the last 0.2 release (the stepping release). It still has the old name; its updater and `install-update` also
   accept `aur-auto-scanner.pkg.tar.zst` and `.sshsig`, signed in the namespace `aur-auto-scanner-package`.
3. Publish `v0.3.0`. Its `PKGBUILD` builds from the new address, so step 1 must be done.

Kept under the old name, because installed copies depend on it: the signature namespaces of the community lists
(`cachy-security-scanner-fplist`, `-blocklist`), `migrate.py` (takes the user's data over) and, **until 0.4.0**, the link
`/usr/bin/cachy-security-scanner` in the package.

## Community lists

`lists/*.json` are validated, stamped with a `published` time and the `commit` (both shown by the app), signed (one signature namespace per list) and uploaded
to the rolling release `lists` by `.github/workflows/lists.yml` on every push that touches `lists/`. Start the workflow
once by hand (*Run workflow*) after the first push, so the release exists. See [`lists/README.md`](https://github.com/ruepp-jenkins/aur-auto-scanner/blob/master/lists/README.md) for
the entry format and review rules.

## How updates reach users

- The app looks for the newest release that has the package **and** its `.sshsig` (drafts are always skipped,
  pre-releases unless the user opted in), and installs nothing itself: see [Updates](updates.md).
- The package is signed in the namespace `aur-auto-scanner-package`; each community list has a namespace of its own. The
  public key is in `updater.py` and in `install_update.py` (a test compares them).
- `install_update.py` is installed as `/usr/lib/aur-auto-scanner/install-update` and runs as root. Keep it
  standard-library only and free of imports from the app.
- **A broken package is not undone automatically.** The workflow therefore builds the tray of the built package before publishing.

### Installations before 0.2.0

They only update through the archive that 0.2.x releases carry. Releases from 0.3.0 on have none, so versions 0.0.4 and
later still find the last 0.2.x, **but only while it is among the 20 newest releases** (the community-list release
counts): their code reads no further. 0.0.1 to 0.0.3 only look at the newest release. Everybody else has to install by
hand (say so in the release notes).

## Development

    python3 -m unittest discover -s tests     # core logic; the GUI tests run headless if PySide6 is installed
    PYTHONPATH=src python3 -m aur_auto_scanner        # needs PySide6

The CI installs PySide6 and runs the GUI tests with `QT_QPA_PLATFORM=offscreen`. Beware of widget attributes that share a
name with Qt members (for example `accepted` or `scroll`): they silently replace Qt's signals and methods; a test checks for it.

## Website (GitHub Pages)

The help is also published as a website with Jekyll and the **Hacker** theme. *Settings → Pages* must use the branch
`master` and the folder `/ (root)`.

- `_config.yml` sets the theme and enables `jekyll-relative-links` (so `[x](page.md)` links work on the site as on GitHub).
- `_includes/head-custom.html` loads Mermaid, which turns the ` ```mermaid ` blocks into diagrams (Jekyll alone shows them as code).
- Jekyll (kramdown) is stricter than GitHub: **tables, lists and quotes need an empty line before them**, also directly after a heading.
- Links to files outside `docs/` (for example the lists) are absolute GitHub URLs.
