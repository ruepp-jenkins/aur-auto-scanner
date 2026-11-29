# 🔎 Findings window ("Possible compromise")

← [Help overview](README.md)

When a package scan finds something new, the app shows a notification and opens this window. It is your **review desk**:
you see every finding, inspect the files behind it, accept entries you consider harmless, or – if you decide so – remove a
package.

> 🧠 **A finding is a hint, not a verdict.** A blocklist match means "this package/version is on a list of compromised
> software". A heuristic finding (`aur-scan`) means "this looks suspicious". Check before you act.

![Findings window with two example findings](screenshots/findings.png)
![The same window with the details shown](screenshots/findings-details.png)

*(Made-up example packages; rendered with the KDE Breeze Dark theme, without the window title bar.)*

## What you see

| Part | Purpose |
|---|---|
| **Title and scan info** | the summary and when the scan ran (`14:32, automatic scan`) |
| **One row per finding** | severity, title, package and version; with *Show details* also the explanation and rule codes |
| **Buttons per entry** | **Open files**, **Ignore**, **Report false positive** (faint green) and **Report malicious** (faint red) (below) |
| **Notes** | what the app did with the results, e.g. *"1 finding hidden by the community false-positive list"* |
| **Yellow banner** | a newer scan has [updated the window](#-one-window-that-stays-current); it says what changed |
| **Show details** | expands the explanations |
| **Remove packages…** | removal flow, only for critical findings of known packages |
| **Close** | closes the window; nothing changes |

## 🔄 One window that stays current

There is only **one** findings window. While it is open (also minimised), every package scan updates it:

- The banner says when it was updated and what changed (`1 new, 1 gone` or `no change`). New entries start with
  **NEW**.
- Without a change in the findings the list is not touched, so your scroll position stays.
- If a scanner **fails**, its earlier findings stay in the list and the banner says so: an error never looks like clean.
  A skipped scan changes nothing.
- If nothing is found any more, the window stays open and says so. Earlier results remain in the
  [history](scan-history.md).
- While the question *Remove with pacman -Rns?* is open, the update waits for your answer.

After you close it, it opens again when an automatic scan finds something **new or changed**, with every scan you start
yourself, and with the first findings after the app was started.

## Buttons

### 📂 Open files

Opens the **folder** with the files the scanner looked at (usually the PKGBUILD folder in your AUR helper's cache) in
your editor – or in the file manager if no editor is found.

- **Nothing is executed.** The app starts the editor with the *folder path* as its only argument. It does not run files
  from the folder, does not open single files with their default handler and does not use a shell.
- ⚠️ An editor that opens a whole folder may be able to run things from it (for example VS Code tasks in
  `.vscode/tasks.json`). Keep the folder in **Restricted Mode** and answer *No* when the editor asks whether you trust
  the folder.
- For a package the app [fetched itself](scanner-lifecycle.md#-packages-that-no-helper-cache-holds), the folder is its copy below `~/.cache/aur-auto-scanner/aur/work/`.
  It contains unchecked downloads: be at least as careful.
- Choose your editor with *Editor for "Open files"* in the [settings](settings.md#general) (empty = automatic).

### ✅ Ignore

Accepts **one entry**: this package, **in this version**, for this rule. It is a deliberate "I looked at it, it is fine".

- The next scan no longer reports exactly that. After an update of the package (new version) it is reported again if it
  still applies.
- Greyed out when the version is unknown (it cannot be bound to a version then).
- Ignores are listed in [Settings → Accepted findings](settings.md#ignoring-findings); **Revoke selected** undoes one.
- After you ignore something, the app rescans so the result is current.

### 📣 Report false positive

For a finding you checked and found wrong. It opens a **prefilled form on GitHub** in your browser (package, version and
rule code are filled in, plus the versions of the app, scanners and lists; you need a GitHub account). The app sends nothing itself; you review the text and submit. If the
project accepts it, the entry goes into the signed [community false-positive list](scanners-and-lists.md#-reporting-a-false-positive-or-a-malicious-package).
This does not hide the finding on your machine, use **Ignore** for that.

### 🚩 Report malicious

For a package you checked and consider really malicious. It opens the **blocklist form** on GitHub, prefilled with the
package and version. Only report what you have verified; the maintainers review every proposal before it reaches the
signed [community blocklist](scanners-and-lists.md#-reporting-a-false-positive-or-a-malicious-package).

### 🗑️ Remove packages…

Offered only for **critical** findings that map to an installed package.

1. You click the button; a confirmation lists the packages (unless you switched this off in the settings).
2. The system asks for your password (polkit).
3. The app runs `pkexec pacman -Rns --noconfirm -- <packages>`.

This is the only place where the app uses root rights. Check the list in the confirmation: removing the wrong package
could break software that depends on it.

## A sensible way to handle a finding

1. **Read** the title, details and rule codes. Use *Show details*.
2. **Open files** and look at the PKGBUILD and install scripts: unusual downloads, `curl | sh`, obfuscated code, unknown
   sources?
3. **Search** for the package name and version together with "malware" or "AUR comment" (the AUR page's comments are
   often the first place where attacks are reported).
4. Decide:
   - **Looks wrong** → *Remove packages…*, and if you used the software, consider that credentials on that machine could
     be affected.
   - **Harmless (false positive)** → *Ignore*. You can also propose it for the community list, see
     [Scanners and community lists](scanners-and-lists.md#-reporting-a-false-positive-or-a-malicious-package) with **Report false positive**.
   - **Unsure** → leave it, ask in the package's AUR comments or the Arch forums.

The complete record stays in the [scan history](scan-history.md).
