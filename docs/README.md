# 🛡️ CachyOS Security Scanner – Help

Welcome! This is the help for the **CachyOS Security Scanner**, a small tray tool for CachyOS / Arch desktops that
watches your system for **compromised AUR packages** and (optionally) **malware in binaries**.

> **The most important thing first:** the scanners are **not part of this project**. This app is the *user interface and
> scheduler* around independent, open-source projects: [**aur-malware-check**](https://github.com/lenucksi/aur-malware-check) by lenucksi,
> [**ks-aur-scanner**](https://github.com/KiefStudioMA/ks-aur-scanner) (`aur-scan`) by KiefStudioMA and
> [**ClamAV**](https://www.clamav.net/). Thank you to their authors! The app starts them, keeps the AUR scanners up to
> date, collects the results and tells you. The only matching it does itself is against the project's own
> [community blocklist](scanners-and-lists.md#-community-lists). Nothing is ever removed without your click and your
> confirmation.

## ⚡ In 30 seconds

```mermaid
flowchart LR
    T["⏰ Triggers<br/>start · package update · interval · click"] --> A["🛡️ Security Scanner<br/>(tray app)"]
    A --> S1["aur-malware-check"]
    A --> S2["aur-scan<br/>(optional)"]
    A --> S3["community blocklist"]
    A --> S4["ClamAV<br/>(binaries)"]
    S1 & S2 & S3 & S4 --> R["📋 Scan history"]
    R --> N["🔔 Notification<br/>+ coloured tray icon"]
    N --> F["🔎 Findings window<br/>review · open files · ignore · remove"]
```

| You see | It means |
|---|---|
| 🟢 green shield in the tray | the last scan found nothing |
| 🟠 orange shield | warnings – worth a look |
| 🔴 red shield | **critical** – a known-bad or very suspicious package |
| ❌ red cross | a scan could not run (setup problem) – see the history |

## 📚 Help pages

### Using the app

| Page | What you find there |
|---|---|
| 🚀 [Getting started](getting-started.md) | Install, the welcome tour, what happens in the first minutes |
| 🔔 [Tray icon and notifications](tray-and-notifications.md) | The tray menu, icon colours, click behaviour, notifications |
| 📜 [Scan history](scan-history.md) | Reading, sorting, filtering the log of all scans |
| 🔎 [Findings window](findings-window.md) | What to do when something is found: open files, ignore, remove |
| ⚙️ [Settings reference](settings.md) | Every option, its default and its key in the settings file |
| 🧪 [Scanners and community lists](scanners-and-lists.md) | Which tool does what, false positives, signed lists |
| 🔄 [Updates](updates.md) | New versions: how you install them and why that is safe; coming from before 0.2.0 |
| 🔁 [Scanner lifecycle](scanner-lifecycle.md) | Where the scanner tools come from, how they are checked, updated and called |
| 🧩 [AUR helpers](aur-helpers.md) | paru is supported; yay needs a setting; the start-up hint |

### Setting things up

| Page | What you find there |
|---|---|
| 🦠 [Set up ClamAV](setup-clamav.md) | Install and test `clamd` for binary scans, step by step |
| 🧰 [Requirements and optional parts](setup-requirements.md) | Tray support, notifications, polkit, git/Rust, Python version, pacman hook |
| 🩹 [Troubleshooting](troubleshooting.md) | Typical problems and how to fix them |

### For technical readers

| Page | What you find there |
|---|---|
| 🔬 [How it works / transparency](how-it-works.md) | Every file it writes, every program it starts, every server it contacts, every privilege it uses |
| 🏗️ [Maintainer notes](maintainers.md) | Releasing, community-list workflow, update trust model, tests |

## 🧭 Typical first steps

1. **Install** the package → [Getting started](getting-started.md).
2. Look at the tray icon. After about a minute the first scan runs; **left-click** the icon to see the
   [scan history](scan-history.md).
3. Optional: tune [when to scan](settings.md#when-to-scan), switch on `aur-scan`, or
   [set up ClamAV](setup-clamav.md) for binary scans.

## ⚠️ Limits you should know

- A clean result is **not a guarantee**. Scanners only know what they know: new attacks can be missed, harmless packages
  can be flagged.
- You decide what to do with a finding. Read it, open the files, search for the package name before removing anything.
- The tools behind the scans are separate projects with their own limits; see [Scanners and community lists](scanners-and-lists.md).

*This help matches the version you run: the tray entry **Help** opens this page, and the **Help** button in the settings opens
the settings reference, both from your version's tag on GitHub.*
