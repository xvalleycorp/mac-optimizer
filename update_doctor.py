#!/usr/bin/env python3
"""macOS Update Doctor — diagnose why macOS updates fail and offer safe fixes.

Stdlib-only. Read-only diagnostics. Auto-fixes prompt for sudo.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

HOME = Path.home()

# ---------- ANSI colors ----------------------------------------------------

class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"

def color(text: str, c: str) -> str:
    return f"{c}{text}{C.RESET}"

ICON = {
    "ok":   color("✓", C.GREEN),
    "warn": color("⚠", C.YELLOW),
    "fail": color("✗", C.RED),
    "info": color("ℹ", C.CYAN),
}

# ---------- Finding model --------------------------------------------------

@dataclass
class Finding:
    name: str
    status: str             # "ok" | "warn" | "fail" | "info"
    message: str
    details: list[str] = field(default_factory=list)
    fix_label: str | None = None
    fix_cmds: list[list[str]] = field(default_factory=list)
    fix_requires_sudo: bool = False
    fix_explanation: str = ""

    def print_(self):
        print(f"{ICON[self.status]} {color(self.name, C.BOLD)} — {self.message}")
        for d in self.details:
            print(color(f"    {d}", C.DIM))

# ---------- Helpers --------------------------------------------------------

def sh(cmd: list[str], timeout: int = 60, sudo: bool = False) -> tuple[int, str, str]:
    """Run a command, return (rc, stdout, stderr). Never raises."""
    full = (["sudo", "-n"] if sudo else []) + cmd
    try:
        r = subprocess.run(full, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"

def human(n: int | float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"

# ---------- Diagnostic checks ---------------------------------------------

def check_system_info() -> Finding:
    rc, out, _ = sh(["sw_vers"])
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    _, model, _ = sh(["sysctl", "-n", "hw.model"])
    _, arch, _ = sh(["uname", "-m"])
    return Finding(
        name="System",
        status="info",
        message=f"{info.get('ProductName','macOS')} {info.get('ProductVersion','?')} (build {info.get('BuildVersion','?')})",
        details=[
            f"Model: {model.strip()}",
            f"Architecture: {arch.strip()}",
        ],
    )

def check_disk_space() -> Finding:
    rc, out, _ = sh(["df", "-k", "/"])
    lines = out.strip().splitlines()
    if len(lines) < 2:
        return Finding("Disk space", "fail", "could not read df")
    parts = lines[1].split()
    # df -k columns: Filesystem 1024-blocks Used Available Capacity ...
    avail_kb = int(parts[3])
    avail_bytes = avail_kb * 1024
    avail_gb = avail_bytes / (1024**3)

    # Also check purgeable via diskutil
    rc, du_out, _ = sh(["diskutil", "info", "/"])
    purgeable_match = re.search(r"Container Free Space:\s+([\d.]+)\s+(\w+)", du_out)
    purgeable_match2 = re.search(r"Volume Free Space:\s+([\d.]+)\s+(\w+)", du_out)
    free_info = []
    if purgeable_match2:
        free_info.append(f"Volume free: {purgeable_match2.group(1)} {purgeable_match2.group(2)}")
    if purgeable_match:
        free_info.append(f"Container free: {purgeable_match.group(1)} {purgeable_match.group(2)}")

    # Apple's installer is conservative: it wants ~1.5-2× the stated requirement as headroom.
    # macOS Tahoe 26.5 (point update) advertises 22.4 GB → need ~35 GB free to actually proceed.
    # Major upgrades (e.g. 26 → 27) want even more.
    if avail_gb >= 40:
        status, msg = "ok", f"{avail_gb:.1f} GB available — plenty for any update"
    elif avail_gb >= 30:
        status, msg = "warn", f"only {avail_gb:.1f} GB available — tight; Apple installer often refuses below ~35 GB free even when advertised need is lower"
    elif avail_gb >= 20:
        status, msg = "fail", f"only {avail_gb:.1f} GB available — installer will refuse most macOS updates (Apple wants ~1.5-2× the advertised size as headroom)"
    elif avail_gb >= 10:
        status, msg = "fail", f"only {avail_gb:.1f} GB available — too little for any macOS update"
    else:
        status, msg = "fail", f"only {avail_gb:.1f} GB available — critical, even small point updates will fail"

    f = Finding("Disk space", status, msg, details=free_info)
    if status != "ok":
        f.fix_label = "Free more space (run mac_optimizer.py first)"
        f.fix_explanation = "macOS stages the full update before installing; insufficient space mid-install causes the 1-hour timeout you've been seeing."
    return f

def check_battery() -> Finding:
    rc, out, _ = sh(["pmset", "-g", "batt"])
    if "Battery" not in out and "InternalBattery" not in out:
        return Finding("Power", "ok", "desktop Mac — no battery check needed")
    # Look for percentage
    m = re.search(r"(\d+)%", out)
    percent = int(m.group(1)) if m else 0
    on_ac = "AC Power" in out or "charging" in out.lower() or "charged" in out.lower()
    if on_ac:
        return Finding("Power", "ok", f"on AC power ({percent}%)")
    if percent >= 50:
        return Finding("Power", "warn", f"{percent}% on battery — plug in before updating",
                       details=["macOS refuses to install updates below 50% on battery"])
    return Finding("Power", "fail", f"{percent}% on battery — plug in before updating",
                   details=["macOS refuses to install updates below 50% on battery"])

def check_local_snapshots() -> Finding:
    rc, out, _ = sh(["tmutil", "listlocalsnapshots", "/"])
    snaps = [l.strip() for l in out.splitlines() if l.strip().startswith("com.apple.TimeMachine.")]
    if not snaps:
        return Finding("Local TimeMachine snapshots", "ok", "no local snapshots — good")
    f = Finding(
        "Local TimeMachine snapshots", "warn",
        f"{len(snaps)} local snapshot(s) found — may be holding GBs as 'purgeable'",
        details=[f"  • {s}" for s in snaps[:6]] + ([f"  … +{len(snaps)-6} more"] if len(snaps) > 6 else []),
    )
    # Build fix: delete each by date suffix
    cmds = []
    for snap in snaps:
        # snapshot name like com.apple.TimeMachine.2025-05-14-123456.local
        m = re.search(r"\.(\d{4}-\d{2}-\d{2}-\d{6})", snap)
        if m:
            cmds.append(["tmutil", "deletelocalsnapshots", m.group(1)])
    if cmds:
        f.fix_label = f"Delete all {len(cmds)} local snapshot(s)"
        f.fix_cmds = cmds
        f.fix_requires_sudo = True
        f.fix_explanation = "Local snapshots are auto-purged when disk is full, but during update staging this can cause race conditions and failures."
    return f

def check_library_updates() -> Finding:
    """/Library/Updates is where macOS stages downloaded updates."""
    updates_dir = Path("/Library/Updates")
    if not updates_dir.exists():
        return Finding("/Library/Updates", "ok", "no staged updates")
    try:
        items = list(updates_dir.iterdir())
    except PermissionError:
        return Finding("/Library/Updates", "info", "exists (need sudo to inspect)",
                       details=["sudo ls -la /Library/Updates"])
    if not items:
        return Finding("/Library/Updates", "ok", "empty")
    # Compute size
    rc, out, _ = sh(["du", "-sk", str(updates_dir)])
    size_kb = 0
    if out.strip():
        try:
            size_kb = int(out.split()[0])
        except (ValueError, IndexError):
            pass
    size_bytes = size_kb * 1024
    # Age of oldest item
    oldest = min((p.stat().st_mtime for p in items if p.exists()), default=0)
    import time
    age_days = (time.time() - oldest) / 86400 if oldest else 0
    details = [f"  • {p.name}" for p in items[:5]]
    if len(items) > 5:
        details.append(f"  … +{len(items)-5} more")
    details.append(f"Total size: {human(size_bytes)}")
    if oldest:
        details.append(f"Oldest item: {age_days:.0f} days old")

    if age_days > 7 or size_bytes > 1024**3:
        status = "warn" if age_days > 1 else "info"
        if age_days > 14:
            status = "fail"
        f = Finding("/Library/Updates", status,
                    f"{len(items)} staged item(s), {human(size_bytes)}, oldest {age_days:.0f} days",
                    details=details)
        f.fix_label = "Clear /Library/Updates (re-download from scratch)"
        f.fix_cmds = [["rm", "-rf", "/Library/Updates"], ["mkdir", "-p", "/Library/Updates"], ["chown", "root:wheel", "/Library/Updates"], ["chmod", "775", "/Library/Updates"]]
        f.fix_requires_sudo = True
        f.fix_explanation = "Partial/stale downloads here are a top cause of mid-install failures. Clearing forces a clean re-download."
        return f
    return Finding("/Library/Updates", "ok", f"{len(items)} item(s), {human(size_bytes)}", details=details)

def check_softwareupdate_state() -> Finding:
    rc, out, err = sh(["softwareupdate", "--list", "--no-scan"], timeout=30)
    combined = (out + err).strip()
    if "No new software available" in combined:
        return Finding("Software Update queue", "ok", "no pending updates in queue")
    # Extract update names
    pending = []
    for line in combined.splitlines():
        s = line.strip()
        if s.startswith("* Label:") or s.startswith("* ") and "Label" in s:
            pending.append(s)
        elif "Title:" in s:
            pending.append(s)
    if pending:
        return Finding("Software Update queue", "info", f"{len(pending)} item(s) listed (cached)",
                       details=pending[:6])
    return Finding("Software Update queue", "info", "no cached info — run `softwareupdate --list` to refresh")

def check_softwareupdate_cache() -> Finding:
    """Clear user-level softwareupdate caches. (System catalog is auto-managed since Sonoma.)"""
    cache_glob = list(HOME.glob("Library/Caches/com.apple.SoftwareUpdate*"))
    if not cache_glob:
        return Finding("Software Update cache", "ok",
                       "no user-level softwareupdate cache to clear",
                       details=["System catalog (/var/db/softwareupdate) is auto-managed by macOS — do not modify."])
    f = Finding("Software Update cache", "info",
                f"{len(cache_glob)} user-level cache item(s) — clearable",
                details=[f"  • {p}" for p in cache_glob])
    f.fix_label = "Clear user softwareupdate caches"
    f.fix_cmds = [["rm", "-rf", str(p)] for p in cache_glob]
    f.fix_requires_sudo = False  # user-owned files
    f.fix_explanation = (
        "Clears ~/Library/Caches/com.apple.SoftwareUpdate*. "
        "System-level catalog management was removed in macOS Sonoma — "
        "`softwareupdate --clear-catalog` no longer works. "
        "To force a fresh state, reboot after clearing /Library/Updates."
    )
    return f

def check_time_sync() -> Finding:
    rc, out, _ = sh(["systemsetup", "-getusingnetworktime"], sudo=False)
    # systemsetup may require sudo on some macOS versions — try without first
    if "Network Time:" in out:
        if "On" in out:
            rc2, srv, _ = sh(["systemsetup", "-getnetworktimeserver"])
            srv_str = srv.replace("Network Time Server:", "").strip() or "unknown"
            return Finding("Time sync", "ok", f"network time ON ({srv_str})")
        return Finding("Time sync", "warn", "network time is OFF — clock may drift and break SSL",
                       details=["Enable in System Settings → General → Date & Time"])
    # Fallback: check sntp directly
    rc, out, _ = sh(["sntp", "time.apple.com"], timeout=10)
    if rc == 0 and "+/-" in out:
        return Finding("Time sync", "ok", "time.apple.com reachable")
    return Finding("Time sync", "info", "could not verify time sync — check manually if updates fail with TLS errors")

def check_mdm_profiles() -> Finding:
    rc, out, _ = sh(["profiles", "list"], sudo=False)
    if "There are no configuration profiles installed" in out:
        return Finding("MDM profiles", "ok", "no MDM profiles installed")
    if rc != 0:
        return Finding("MDM profiles", "info", "could not list (may need sudo)",
                       details=["sudo profiles list"])
    lines = [l for l in out.splitlines() if l.strip() and "attribute:" in l]
    if lines:
        return Finding("MDM profiles", "warn",
                       f"{len(lines)} profile(s) installed — corporate MDM can block/defer updates",
                       details=lines[:5])
    return Finding("MDM profiles", "ok", "no relevant profiles found")

def check_recovery_volume() -> Finding:
    rc, out, _ = sh(["diskutil", "apfs", "list"])
    if "Recovery" in out:
        # count
        n = len(re.findall(r"APFS Volume[^\n]*\n[^\n]*\n[^\n]*Name:\s*Recovery", out))
        if n == 0:
            # Fallback simpler scan
            n = out.count("Name:                      Recovery")
        return Finding("Recovery volume", "ok", "Recovery volume present" + (f" (x{n})" if n > 1 else ""))
    return Finding("Recovery volume", "fail",
                   "no Recovery volume detected — required for installing updates",
                   details=["This is unusual. Without Recovery, the installer cannot complete restart-phase setup.",
                            "Consider reinstalling macOS from Internet Recovery (Cmd+Option+R at boot)."])

def check_apfs_health() -> Finding:
    # Read-only quick check
    rc, out, err = sh(["diskutil", "verifyVolume", "/"], timeout=180)
    combined = out + err
    if "appears to be OK" in combined or "is OK" in combined:
        return Finding("APFS health", "ok", "root volume verifies clean")
    if "could not be unmounted" in combined or "live verification" in combined.lower():
        return Finding("APFS health", "info", "skipped (root volume can't be live-verified while booted)",
                       details=["Run `diskutil verifyVolume /` from Recovery mode if you suspect corruption."])
    return Finding("APFS health", "warn", "verify returned non-clean result",
                   details=combined.strip().splitlines()[-5:])

def scan_install_log(lines_back: int = 2000) -> Finding:
    """Scan /var/log/install.log for the last update failure."""
    log_path = Path("/var/log/install.log")
    if not log_path.exists():
        return Finding("Install log", "info", "/var/log/install.log not found")
    try:
        with log_path.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            # Read last ~500KB
            fh.seek(max(0, size - 500_000))
            raw = fh.read().decode("utf-8", errors="ignore")
    except PermissionError:
        return Finding("Install log", "info", "cannot read /var/log/install.log without sudo",
                       details=["sudo tail -n 200 /var/log/install.log"])
    recent_lines = raw.splitlines()[-lines_back:]

    error_keywords = re.compile(
        r"(error|fail(ed)?|insufficient|corrupt|unable to|cannot|denied|kernel panic|"
        r"could not|invalid|gateway timeout|no space)",
        re.IGNORECASE,
    )
    interesting_keywords = re.compile(
        r"(InstallAssistant|SoftwareUpdate|softwareupdated|macOSInstaller|"
        r"OSInstaller|MAUpdate|MA[ \-]install|update_action|InstallerSandbox)",
        re.IGNORECASE,
    )

    errors: list[str] = []
    for line in recent_lines:
        if interesting_keywords.search(line) and error_keywords.search(line):
            errors.append(line.strip())

    if not errors:
        return Finding("Install log", "ok", "no recent install errors in /var/log/install.log",
                       details=[f"(scanned last {len(recent_lines)} lines)"])

    # Dedupe similar lines
    seen, unique_errors = set(), []
    for e in reversed(errors):
        key = re.sub(r"\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}|0x[0-9a-fA-F]+|pid \d+", "*", e)[:200]
        if key not in seen:
            seen.add(key)
            unique_errors.append(e)
        if len(unique_errors) >= 10:
            break

    return Finding("Install log",
                   "fail" if len(unique_errors) >= 3 else "warn",
                   f"found {len(errors)} install-related error line(s) (showing {len(unique_errors)} unique)",
                   details=[f"  ▸ {e[:240]}" for e in unique_errors])

# ---------- Auto-fix runner -----------------------------------------------

def run_autofixes(findings: list[Finding]):
    fixable = [f for f in findings if f.fix_cmds]
    if not fixable:
        print(color("\nNo auto-fixes available.", C.DIM))
        return

    print(color("\n" + "═" * 50, C.CYAN))
    print(color("Available auto-fixes", C.BOLD + C.CYAN))
    print(color("═" * 50, C.CYAN))
    for i, f in enumerate(fixable, 1):
        sudo_tag = color(" [sudo]", C.YELLOW) if f.fix_requires_sudo else ""
        print(f"\n{color(str(i)+'.', C.BOLD)} {f.fix_label}{sudo_tag}")
        if f.fix_explanation:
            print(color(f"     {f.fix_explanation}", C.DIM))
        for cmd in f.fix_cmds:
            prefix = "sudo " if f.fix_requires_sudo else ""
            print(color(f"     $ {prefix}{' '.join(cmd)}", C.DIM))

    try:
        ans = input(color("\nWhich fixes to run? (e.g. '1,3' or 'all' or empty to skip): ", C.YELLOW)).strip().lower()
    except EOFError:
        print(color("\n  No input — skipped.", C.DIM))
        return
    if not ans:
        print(color("  Skipped.", C.DIM))
        return
    if ans == "all":
        chosen = list(range(1, len(fixable) + 1))
    else:
        try:
            chosen = [int(x.strip()) for x in ans.split(",") if x.strip()]
        except ValueError:
            print(color("  Invalid input — skipped.", C.RED))
            return

    needs_sudo = any(fixable[i-1].fix_requires_sudo for i in chosen if 1 <= i <= len(fixable))
    if needs_sudo:
        print(color("\nSome fixes need sudo — you'll be prompted for your password.", C.DIM))
        rc = subprocess.run(["sudo", "-v"]).returncode
        if rc != 0:
            print(color("  Sudo auth failed — aborting fixes.", C.RED))
            return

    for i in chosen:
        if not (1 <= i <= len(fixable)):
            continue
        f = fixable[i-1]
        print(color(f"\n→ {f.fix_label}", C.CYAN))
        for cmd in f.fix_cmds:
            full = (["sudo"] if f.fix_requires_sudo else []) + cmd
            print(color(f"  $ {' '.join(full)}", C.DIM))
            r = subprocess.run(full)
            if r.returncode != 0:
                print(color(f"  ✗ exited with code {r.returncode}", C.RED))
                break
        else:
            print(color("  ✓ done", C.GREEN))

# ---------- Main report ----------------------------------------------------

CHECKS = [
    ("System info",                    check_system_info),
    ("Disk space",                     check_disk_space),
    ("Power / battery",                check_battery),
    ("Local TimeMachine snapshots",    check_local_snapshots),
    ("/Library/Updates (staged)",      check_library_updates),
    ("Software Update queue",          check_softwareupdate_state),
    ("Software Update catalog reset",  check_softwareupdate_cache),
    ("Time sync",                      check_time_sync),
    ("MDM profiles",                   check_mdm_profiles),
    ("Recovery volume",                check_recovery_volume),
    ("APFS health",                    check_apfs_health),
    ("Install log scan",               scan_install_log),
]

def main():
    if sys.platform != "darwin":
        print(color("This tool is for macOS only.", C.RED))
        sys.exit(1)

    print(color("\n🩺 macOS Update Doctor", C.BOLD + C.MAGENTA))
    print(color("Diagnosing why macOS updates fail. Read-only checks first; fixes prompt for sudo.\n", C.DIM))

    findings: list[Finding] = []
    for i, (label, fn) in enumerate(CHECKS, 1):
        print(color(f"[{i}/{len(CHECKS)}] {label}...", C.DIM), flush=True)
        try:
            f = fn()
        except Exception as e:  # never crash on a single check
            f = Finding(label, "info", f"check skipped ({type(e).__name__}: {e})")
        findings.append(f)

    print(color("\n" + "═" * 50, C.CYAN))
    print(color("Diagnosis", C.BOLD + C.CYAN))
    print(color("═" * 50, C.CYAN))
    for f in findings:
        f.print_()

    # Summary
    counts = {"ok": 0, "warn": 0, "fail": 0, "info": 0}
    for f in findings:
        counts[f.status] += 1
    print(color("\n" + "═" * 50, C.CYAN))
    print(f"  {ICON['ok']} {counts['ok']} OK    "
          f"{ICON['warn']} {counts['warn']} warning(s)    "
          f"{ICON['fail']} {counts['fail']} problem(s)    "
          f"{ICON['info']} {counts['info']} info")
    print(color("═" * 50, C.CYAN))

    # Top recommendation
    fails = [f for f in findings if f.status == "fail"]
    warns = [f for f in findings if f.status == "warn"]
    if fails:
        print(color("\n  Most likely cause(s) of your update failures:", C.BOLD + C.RED))
        for f in fails:
            print(color(f"   • {f.name}: {f.message}", C.RED))
    elif warns:
        print(color("\n  Likely contributing factors:", C.BOLD + C.YELLOW))
        for f in warns:
            print(color(f"   • {f.name}: {f.message}", C.YELLOW))
    else:
        print(color("\n  No obvious problems found. If updates still fail, try the auto-fixes below to reset state.", C.GREEN))

    run_autofixes(findings)

    print(color("\nDone. After fixes, restart your Mac and try the update again from System Settings → General → Software Update.", C.DIM))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(color("\nInterrupted.", C.DIM))
