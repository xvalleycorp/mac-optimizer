# Mac Optimizer

A Python CLI toolkit for **disk optimization**, **macOS update diagnostics**, and **threat scanning**. No external libraries required — runs with the Python 3 that ships with macOS.

Three tools included:

| Tool | Purpose | Needs sudo? |
|---|---|---|
| [`mac_optimizer.py`](mac_optimizer.py) | Clean caches, reclaim disk space | No (moves to Trash) |
| [`update_doctor.py`](update_doctor.py) | Diagnose & fix failed macOS updates | Yes (for auto-fixes) |
| [`threat_scanner.py`](threat_scanner.py) | Heuristic scan for persistence, hijacking, suspicious files | No (read-only) |

All three are designed to be **safe**: preview/report first, confirm before any action, move files to Trash instead of `rm -rf`. The threat scanner is fully read-only.

---

## Requirements

- macOS (tested on macOS 26.3.1)
- Python 3.7+ (preinstalled on modern macOS — verify with `python3 --version`)
- No `pip install` needed — standard library only

## Installation

```bash
chmod +x /Users/steve/Workspaces/Utilities/mac-optimizer/*.py

# (Optional) Shell aliases
cat >> ~/.zshrc <<'EOF'
alias macopt='python3 /Users/steve/Workspaces/Utilities/mac-optimizer/mac_optimizer.py'
alias macdoc='python3 /Users/steve/Workspaces/Utilities/mac-optimizer/update_doctor.py'
alias macscan='python3 /Users/steve/Workspaces/Utilities/mac-optimizer/threat_scanner.py'
EOF
source ~/.zshrc
```

---

## 1. `mac_optimizer.py` — Disk Optimizer

### Features

| # | Feature | Description |
|---|---|---|
| 1 | Scan disk usage | List largest directories in `~`, `~/Library`, `~/Documents`, `~/Downloads`, `/Applications` |
| 2 | Clean caches & temp files | `~/Library/Caches`, `~/Library/Logs`, crash reports, browser caches |
| 3 | Clean Xcode / iOS Simulator junk | DerivedData, DeviceSupport, CoreSimulator caches, CocoaPods/SwiftPM caches + `xcrun simctl delete unavailable` |
| 4 | Preview ALL (dry-run) | Show all reclaimable size; deletes nothing |
| 5 | Empty Trash | Empty via Finder (osascript) |
| 6 | Deep dive into ~/Library | Drill into Application Support, Containers, Group Containers, Mobile Documents to find heavy apps |
| 7 | Clean IDE & Electron-app caches | VS Code, Cursor, Kiro, Claude, dyad, Lark, Slack, Chrome (per-profile) — only Cache/Code Cache/GPUCache/Service Worker subdirs; never touches user data |
| 8 | Clean legacy dev tools | Xamarin (if you no longer use it) |
| 9 | OrbStack cleanup guide | Show size + `docker system prune` / `orb` commands to reclaim OrbStack disk usage |

### Usage

```bash
python3 /Users/steve/Workspaces/Utilities/mac-optimizer/mac_optimizer.py
# or, with alias
macopt
```

You'll see an interactive menu:

```
╭─ Mac Optimizer ─────────────────────────╮
│  1. Scan disk usage                      │
│  2. Clean caches & temp files            │
│  3. Clean Xcode / iOS Simulator junk     │
│  4. Preview ALL (dry-run, no deletion)   │
│  5. Empty Trash                          │
│  6. Deep dive into ~/Library             │
│  7. Clean IDE & Electron-app caches      │
│  8. Clean legacy dev tools (Xamarin, …)  │
│  9. OrbStack cleanup guide               │
│  q. Quit                                 │
╰─────────────────────────────────────────╯
```

### Recommended workflow

**First-time / disk nearly full:**

1. **Option 4** — Preview ALL: see total reclaimable size without deleting anything
2. **Option 1** — Scan disk usage: find heavy directories (might be app data, not junk)
3. **Option 2** — Clean caches: safest cleanup
4. **Option 3** — Clean Xcode junk: if you're an iOS/macOS developer
5. **Option 7** — Clean IDE/Electron caches: if you use VS Code / Cursor / Claude desktop / Chrome heavily
6. **Option 6** — Deep dive ~/Library: identify heavy apps (Slack, Spotify, OrbStack, …)
7. **Option 5** — Empty Trash to actually reclaim disk space

**Periodic (weekly / biweekly):**

- Just run **2 → 7 → 5**. Caches and IDE data accumulate quickly.

### How each action works

Every cleanup action follows the same flow:

1. **Build plan** — Measure target paths (`du -sk`)
2. **Preview** — Print size + path table with notes (e.g., "apps will regenerate")
3. **Confirm** — Prompt `[y/N]`, default `N` (safe)
4. **Execute** — Move each file to `~/.Trash` (never `rm -rf`)
5. **Report** — Print total GB freed

Example output for option 2:

```
🧹 Caches & temp files — preview
      8.1 GB  User caches  (apps will regenerate)
              └─ /Users/steve/Library/Caches
      4.5 GB  Chrome cache
              └─ /Users/steve/Library/Caches/Google/Chrome
    186.6 MB  User logs  (old app logs)
              └─ /Users/steve/Library/Logs
  ...
  Total reclaimable: 12.8 GB

  Files will be moved to ~/.Trash (restorable until you empty it).

Proceed? [y/N]: y
  → User caches... freed ~8.1 GB
  → Chrome cache... freed ~0 B
  → User logs... freed ~186.6 MB
  ...
✓ Freed ~8.3 GB. Empty Trash to reclaim space.
```

> **Note:** Some paths overlap (e.g., Chrome cache lives inside User caches). The preview may double-count, but the actual outcome is correct — the inner path is already empty by the time its target is processed.

### Safety guarantees

1. **Trash, not delete** — Every file is `shutil.move`'d into `~/.Trash`. Recover via Finder → Trash → right-click → Put Back.
2. **Dry-run by default** — Option 4 only scans and prints sizes; never deletes.
3. **Explicit confirms** — Each cleanup prompts `[y/N]` with default `N`. Risky items (Xcode Archives, Simulator devices) require a separate confirm.
4. **SIP-protected paths skipped** — macOS guards some system caches (HomeKit, CloudKit, Safari, FindMy). The tool prints `Operation not permitted` and continues. This is correct behavior, not a bug.
5. **Option 7 never touches user data** — Only well-known cache subdirs (`Cache`, `Code Cache`, `GPUCache`, `Service Worker`, `CachedExtensionVSIXs`, `logs`, `Crashpad`). Settings, extensions, history, login data, workspace storage are untouched.
6. **Full paths shown** — Every path is printed before deletion. Read carefully before typing `y`.

### Real-world example

Starting state on a MacBook Air (macOS 26.3.1):

```
Filesystem        Size    Used   Avail Capacity
/dev/disk3s1s1   228Gi    12Gi    11Gi    53%
```

After running options 2 → 3 → 7 → 8 → empty Trash:

```
Filesystem        Size    Used   Avail Capacity
/dev/disk3s1s1   228Gi    12Gi    27Gi    31%
```

**Reclaimed: ~16 GB.** Breakdown:

| Source | Size |
|---|---|
| User caches & logs (option 2) | 8.3 GB |
| Xcode CoreSimulator caches (option 3) | 2.9 GB |
| VS Code / Kiro / dyad / Chrome / Claude caches (option 7) | 4.4 GB |
| Xamarin legacy (option 8) | 0.8 GB |

Most apps regenerate their cache within a few minutes of next launch.

### FAQ / Troubleshooting

**`Operation not permitted` when cleaning some Apple caches**
Expected. macOS SIP/TCC protects several system caches (HomeKit, CloudKit, Safari, FindMy). The tool skips them safely; other caches still get cleaned.

**Disk free space doesn't increase after cleanup**
Files were moved to Trash. Run **option 5** or empty Trash via Finder to actually reclaim space.

**Option 5 reports `Finder got an error -128`**
Finder couldn't access certain files in Trash. Either:
- Open Finder → click Trash icon → right-click → Empty Trash
- Or: System Settings → Privacy & Security → Full Disk Access → enable for Terminal/iTerm

**`du -sk -d 1` usage error**
Already fixed. macOS `du` rejects `-s` combined with `-d`. The tool uses `du -k -d N`.

**OrbStack 21 GB doesn't show up in option 7**
Correct — OrbStack stores **user data** (VMs, Docker containers, images), not cache. The tool won't auto-delete that. Use **option 9** for `docker system prune` guidance.

**Tool slow when scanning ~/Library**
~/Library can be 30-60 GB and contains millions of files. The first scan takes 1-2 minutes; subsequent runs are faster due to filesystem cache.

**Will running apps be affected by cache cleanup?**
Most Electron apps (VS Code, Cursor, Chrome…) rebuild their cache transparently. If an open app crashes (rare), restart it. For maximum safety, quit the app first.

### Extending

**Add a new path to clean**

Open `mac_optimizer.py` and find the `Target` lists:

```python
SAFE_CACHES: list[Target] = [
    Target("User caches", HOME / "Library/Caches", "contents", "apps will regenerate"),
    # add a new line here
]
```

`Target` has 4 fields:
- `label` — display name
- `path` — `pathlib.Path` to the directory
- `mode` — `"contents"` (clear inside, keep the dir) or `"dir"` (remove the dir itself)
- `note` — preview note (optional)

**Add a new Electron app to option 7**

In `build_ide_targets()`, add the app name to the list:

```python
for app_name in ("Code", "Cursor", "Kiro", "Claude", "dyad",
                 "LarkInternational", "Slack", "MyNewApp"):  # ← add here
```

The app must have a folder like `~/Library/Application Support/<AppName>/`.

**Add a new menu option**

1. Write an `action_xxx()` function following the same pattern
2. Add it to the `ACTIONS` dict:
   ```python
   ACTIONS = {
       ...
       "0": action_xxx,
   }
   ```
3. Add a line to the `MENU` string

---

## 2. `update_doctor.py` — macOS Update Doctor

Diagnoses **why macOS updates fail mid-install** (hangs for an hour then errors, restarts back to old OS, "Preparing…" never finishes, etc.). After diagnosis, it offers safe auto-fixes (sudo required).

### When to use

- Update downloaded but install fails
- "Preparing update" hangs then errors out
- Restarts into installer but boots back into old OS
- Software Update list is empty, or shows updates you've already installed
- General health check before a major version upgrade

### Usage

```bash
python3 /Users/steve/Workspaces/Utilities/mac-optimizer/update_doctor.py
```

The tool runs 12 read-only checks (no sudo). At the end, it lists available auto-fixes with the exact commands — you choose which to run. Auto-fixes will prompt for your sudo password.

### The 12 checks

| # | Check | Purpose |
|---|---|---|
| 1 | System info | OS version, build, model, arch |
| 2 | Disk space | Major updates need ≥25 GB; point updates ≥15 GB |
| 3 | Power / battery | Updates require ≥50% battery or AC power |
| 4 | Local TimeMachine snapshots | Snapshots silently consume "purgeable" space |
| 5 | `/Library/Updates` | Where macOS stages downloads — partial/stale files here are the **#1 cause** of mid-install failures |
| 6 | Software Update queue | List pending updates |
| 7 | Software Update cache | Suggests reset if updates fail repeatedly |
| 8 | Time sync | Clock drift → SSL handshake failure |
| 9 | MDM profiles | Corporate profiles can defer/block updates |
| 10 | Recovery volume | Required for the installer's restart phase |
| 11 | APFS health | Verify root volume |
| 12 | Install log scan | Read `/var/log/install.log`, filter recent errors (often pinpoints root cause) |

### Available auto-fixes

**Fix 1: Clear `/Library/Updates`** (sudo)
```bash
sudo rm -rf /Library/Updates
sudo mkdir -p /Library/Updates
sudo chown root:wheel /Library/Updates
sudo chmod 775 /Library/Updates
```
When to use: stale items (>7 days) or partial downloads in `/Library/Updates`. **This is the most effective fix** for "hangs for an hour then fails" — because the installer keeps reusing the partial files.

**Fix 2: Clear user-level softwareupdate cache** (no sudo)
```bash
rm -rf ~/Library/Caches/com.apple.SoftwareUpdate*
```
> **Catalog management was removed from macOS Sonoma onward.** `sudo softwareupdate --clear-catalog` now prints `Catalog management is no longer supported.` The only clearing command still functional is the user-level cache. The system-level catalog (`/var/db/softwareupdate/`) is daemon-managed — don't touch it.
>
> Similarly, both `sudo killall softwareupdated` and `sudo launchctl kickstart -k system/com.apple.softwareupdated` are blocked with `Operation not permitted while System Integrity Protection is engaged`. The only way to force a daemon restart is to **reboot** — which you'll do before retrying the update anyway.

When to use: install log shows `SUMacControllerErrorAccessLost` (multiple clients fighting for the lock) or the Software Update UI is unresponsive.

**Fix 3: Delete local TimeMachine snapshots** (sudo; commands generated from actual snapshot list)
```bash
sudo tmutil deletelocalsnapshots <YYYY-MM-DD-HHMMSS>
```
When to use: the tool found local snapshots and free space is tight.

### Sample output

```
[5/12] /Library/Updates (staged)...
...
✗ /Library/Updates — 4 staged item(s), 899.5 MB, oldest 55 days
      • ProductMetadata.plist
      • Rosetta
      • 047-91568
      • index.plist
    Total size: 899.5 MB
    Oldest item: 55 days old

═══ Diagnosis ═══
  ✓ 6 OK    ⚠ 1 warning(s)    ✗ 2 problem(s)    ℹ 3 info

  Most likely cause(s) of your update failures:
   • /Library/Updates: 4 staged item(s), 899.5 MB, oldest 55 days
   • Install log: found 324 install-related error line(s)

═══ Available auto-fixes ═══
1. Clear /Library/Updates (re-download from scratch) [sudo]
2. Clear user softwareupdate caches

Which fixes to run? (e.g. '1,3' or 'all' or empty to skip):
```

### Workflow when an update fails

1. Run `update_doctor.py` → review the report
2. If disk space is low → run `mac_optimizer.py` first to free GB
3. Re-run the doctor → execute the auto-fixes
4. **Reboot** (required to flush any stuck daemon)
5. Open System Settings → General → Software Update → retry download
6. If it still fails, check the freshest error line:
   ```bash
   sudo tail -n 200 /var/log/install.log | grep -i -E "error|fail|insufficient"
   ```

### Beta channel

If the doctor shows "Beta" in the queue but you don't intend to run beta, **disable the beta channel**: System Settings → General → Software Update → ⓘ next to "Beta Updates" → Off. Beta installers occasionally ship pre-flight bugs (e.g. `cpuFeatures.split` TypeError) that the stable channel doesn't have.

---

## 3. `threat_scanner.py` — macOS Threat Scanner

A **heuristic** scanner that surfaces malware / suspicious activity on macOS. **Read-only** — it reports only; no auto-fix, no quarantine. Heuristic scans produce false positives, so a human should review every finding before acting.

### When to use

- Periodic peace-of-mind check (weekly / monthly)
- After installing an app or script from an unknown source
- After clicking a suspicious link or opening a sketchy attachment
- When the machine behaves oddly: slow, popups, browser redirects, unusual network traffic
- Before reinstalling the OS, to verify a clean baseline

### Usage

```bash
python3 /Users/steve/Workspaces/Utilities/mac-optimizer/threat_scanner.py
```

No sudo, no prompts — just scans and prints a report.

### 4 sections (16 checks)

| Section | Checks |
|---|---|
| **System security posture** | SIP, Gatekeeper, FileVault, Application Firewall, XProtect version |
| **Persistence mechanisms** | LaunchAgents/Daemons (user + system), login items, cron jobs, LoginHook (legacy) |
| **Network hijacking indicators** | `/etc/hosts` non-default entries, DNS resolvers, proxy settings, configuration profiles |
| **Suspicious files & binaries** | Executables in `/tmp` and `/var/tmp`, `~/.ssh/authorized_keys`, SSH/Screen Sharing status, hidden dirs in `~/Library/Application Support` |

### Heuristic flags for launchd persistence

A LaunchAgent/Daemon plist is flagged if any of these apply:

- Binary lives in `/tmp` or `/var/tmp` → strong red flag (`fail`)
- Binary doesn't exist or isn't code-signed → `fail`
- Label looks random (8+ hex chars) → `warn`
- Plist was created/modified within the last 30 days and doesn't match the whitelist → `warn`

Whitelisted prefixes (to suppress noise): `com.apple.`, `com.google.`, `com.microsoft.`, `com.docker.`, `dev.orbstack.`, `com.spotify.`, `com.jetbrains.`, `com.zoom.`, `com.slack.`, `homebrew.`, `org.python.`, `com.brave.`, `org.mozilla.`, `com.objective-see.`, `com.avg.`, `com.grammarly.`, `com.canva.`, `com.anthropic.`, `ai.openclaw.`, and more.

### Sample output

```
🛡  macOS Threat Scanner

━━━ System security posture ━━━━━━━━━━━━━━━━━━━━━
  · check_sip...
  · check_gatekeeper...
  ...

═══ Findings ═══
▾ System security posture
✓ SIP — enabled
✓ Gatekeeper — enabled
✓ FileVault — ON
✓ XProtect — version 5346.0, updated 5 days ago

▾ Persistence mechanisms
ℹ Launchd: unfamiliar but not red-flagged — 2 entries
      • [user agent] com.canva.availability-check-agent.plist → Canva
      • [user agent] ai.openclaw.gateway.plist → ai.openclaw.gateway
✓ Cron jobs (user) — no user cron jobs

  ✓ 15 ok    ℹ 3 info    ⚠ 0 warning    ✗ 0 critical
```

### Limitations (know what this isn't)

- **Heuristic, not real AV.** No malware signature database.
- **Read-only.** Won't quarantine or delete. False positives are common, so manual review is required.
- Some checks need sudo and are skipped (e.g., reading firewall global state, fully listing configuration profiles). The tool prints the sudo command so you can run it yourself.
- Doesn't scan browser extensions (each browser stores them differently).
- Doesn't deeply scan kernel extensions / system extensions.

### Deeper tools (free)

If `threat_scanner.py` raises something specific you want to investigate further, use **Objective-See**'s tools (free, Apple-notarized, well-trusted in the security community):

- **[KnockKnock](https://objective-see.org/products/knockknock.html)** — Comprehensive persistence scanner; checks thousands of known persistence locations. Shows code signatures + VirusTotal hits.
- **[BlockBlock](https://objective-see.org/products/blockblock.html)** — Real-time persistence monitor; alerts when something new installs persistence.
- **[LuLu](https://objective-see.org/products/lulu.html)** — Outbound firewall; alerts on apps phoning home so you can spot suspicious network behavior.
- **[KextViewr](https://objective-see.org/products/kextviewr.html)** — Lists kernel extensions with code-signing info.

### Workflow if you suspect compromise

1. Run `threat_scanner.py` → review findings
2. For anything unfamiliar → Google the label + bundle ID + filename
3. Install KnockKnock → deeper persistence scan
4. Install LuLu → observe outbound traffic for 1-2 days
5. If confirmed compromised: back up data → reinstall macOS from Recovery (Cmd+R) → restore from backup with each app vetted

---

## Project structure

```
mac-optimizer/
├── mac_optimizer.py    # disk optimizer (~500 lines)
├── update_doctor.py    # macOS update diagnostics (~490 lines)
├── threat_scanner.py   # heuristic threat scan (~580 lines)
└── README.md           # this file
```

Each tool is a single self-contained Python file with no third-party dependencies — copy them to any Mac and they run immediately.

---

## License

Personal project — free to modify, copy, and share.
