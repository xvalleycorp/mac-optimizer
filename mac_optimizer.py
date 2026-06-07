#!/usr/bin/env python3
"""Mac Optimizer — interactive CLI to free up disk space on macOS.

Stdlib-only. Always previews sizes before deleting and moves to Trash by default.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

HOME = Path.home()
TRASH = HOME / ".Trash"

# ---------- Path groups ----------------------------------------------------

@dataclass
class Target:
    label: str
    path: Path
    mode: str = "contents"   # "contents" = clear inside, keep dir; "dir" = remove dir itself
    note: str = ""

SAFE_CACHES: list[Target] = [
    Target("User caches",          HOME / "Library/Caches",                                "contents", "apps will regenerate"),
    Target("User logs",            HOME / "Library/Logs",                                  "contents", "old app logs"),
    Target("Crash reports",        HOME / "Library/Application Support/CrashReporter",     "contents", "crash dumps"),
    Target("Saved app state",      HOME / "Library/Saved Application State",               "contents", "window restore data"),
    Target("QuickLook cache",      HOME / "Library/Caches/com.apple.QuickLook.thumbnailcache", "dir", "thumbnail cache"),
]

BROWSER_CACHES: list[Target] = [
    Target("Safari cache",         HOME / "Library/Caches/com.apple.Safari",               "contents"),
    Target("Chrome cache",         HOME / "Library/Caches/Google/Chrome",                  "contents"),
    Target("Firefox cache",        HOME / "Library/Caches/Firefox",                        "contents"),
    Target("Edge cache",           HOME / "Library/Caches/Microsoft Edge",                 "contents"),
    Target("Brave cache",          HOME / "Library/Caches/BraveSoftware/Brave-Browser",    "contents"),
    Target("Arc cache",            HOME / "Library/Caches/Company.ThBrowser",              "contents"),
]

XCODE_SAFE: list[Target] = [
    Target("Xcode DerivedData",       HOME / "Library/Developer/Xcode/DerivedData",              "contents", "rebuild on next compile"),
    Target("iOS DeviceSupport",       HOME / "Library/Developer/Xcode/iOS DeviceSupport",        "contents", "redownloads on next device connect"),
    Target("watchOS DeviceSupport",   HOME / "Library/Developer/Xcode/watchOS DeviceSupport",    "contents"),
    Target("tvOS DeviceSupport",      HOME / "Library/Developer/Xcode/tvOS DeviceSupport",       "contents"),
    Target("CoreSimulator caches",    HOME / "Library/Developer/CoreSimulator/Caches",           "contents"),
    Target("Xcode app caches",        HOME / "Library/Caches/com.apple.dt.Xcode",                "contents"),
    Target("SwiftPM cache",           HOME / "Library/Caches/org.swift.swiftpm",                 "contents"),
    Target("CocoaPods cache",         HOME / "Library/Caches/CocoaPods",                         "contents"),
]

XCODE_RISKY: list[Target] = [
    Target("Xcode Archives",          HOME / "Library/Developer/Xcode/Archives",                 "contents", "⚠ may include shipped builds"),
    Target("Simulator devices",       HOME / "Library/Developer/CoreSimulator/Devices",          "contents", "⚠ wipes app data inside simulators"),
]

LEGACY_TARGETS: list[Target] = [
    Target("Xamarin developer data",  HOME / "Library/Developer/Xamarin",                        "dir",      "remove if no longer using Xamarin"),
    # com.xamarin.fontconfig is root-owned — skipped here, needs sudo
]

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

# ---------- Size helpers ---------------------------------------------------

def human(n: int) -> str:
    """Human-readable bytes."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} PB"

def du_bytes(path: Path) -> int:
    """Return total bytes under `path`. Uses `du -sk` for speed. 0 if missing/error."""
    if not path.exists():
        return 0
    try:
        out = subprocess.run(
            ["du", "-sk", str(path)],
            capture_output=True, text=True, timeout=120,
        )
        # du often partial-fails (permission errors) but still reports a valid total
        if not out.stdout.strip():
            return 0
        kb = int(out.stdout.split()[0])
        return kb * 1024
    except (subprocess.TimeoutExpired, ValueError, IndexError):
        return 0

# ---------- Disk usage analysis -------------------------------------------

def scan_top_dirs(root: Path, depth: int = 1, limit: int = 20, timeout: int = 600) -> list[tuple[int, Path]]:
    """List the largest directories under `root`. Tolerates partial permission failures."""
    if not root.exists():
        return []
    try:
        # macOS du: -s and -d are mutually exclusive — use -k -d N for breakdown
        out = subprocess.run(
            ["du", "-k", "-d", str(depth), str(root)],
            capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        return []
    rows: list[tuple[int, Path]] = []
    for line in out.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        try:
            kb = int(parts[0])
        except ValueError:
            continue
        p = Path(parts[1])
        if p.resolve() == root.resolve():
            continue
        rows.append((kb * 1024, p))
    rows.sort(reverse=True)
    return rows[:limit]

def _print_scan_rows(rows: list[tuple[int, Path]]):
    if not rows:
        print(color("  (empty or unreadable)", C.DIM))
        return
    max_size = rows[0][0] or 1
    for size, p in rows:
        bar_len = min(30, int(size / max_size * 30))
        bar = "█" * bar_len + "░" * (30 - bar_len)
        print(f"  {color(bar, C.BLUE)} {color(human(size).rjust(10), C.YELLOW)}  {p.name}")

def action_scan():
    print(color("\n📊 Disk usage scan\n", C.BOLD + C.CYAN))
    df = subprocess.run(["df", "-h", "/"], capture_output=True, text=True).stdout
    print(color(df.strip(), C.DIM))

    roots = [
        ("Home (~)", HOME, 1),
        ("~/Library (deep dive — usually the biggest)", HOME / "Library", 1),
        ("~/Documents", HOME / "Documents", 1),
        ("~/Downloads", HOME / "Downloads", 1),
        ("~/Desktop", HOME / "Desktop", 1),
        ("/Applications", Path("/Applications"), 1),
    ]

    print(color("\nScanning... (may take 1-2 min for ~/Library)", C.DIM))
    for label, root, depth in roots:
        print(color(f"\n▶ Top entries in {label}", C.BOLD))
        rows = scan_top_dirs(root, depth=depth, limit=12)
        _print_scan_rows(rows)

def action_library_deep_dive():
    """Drill into the usual ~/Library suspects that hoard space."""
    print(color("\n🔍 ~/Library deep dive\n", C.BOLD + C.CYAN))
    targets = [
        HOME / "Library/Application Support",
        HOME / "Library/Containers",
        HOME / "Library/Group Containers",
        HOME / "Library/Mobile Documents",   # iCloud Drive cache
        HOME / "Library/Mail",
        HOME / "Library/Messages",
        HOME / "Library/Developer",
        HOME / "Library/Photos",
        HOME / "Library/CloudStorage",       # Dropbox/Drive/OneDrive bridges
    ]
    print(color("Scanning... (may take 1-2 min)", C.DIM))
    for root in targets:
        if not root.exists():
            continue
        size = du_bytes(root)
        if size < 50 * 1024 * 1024:  # skip < 50 MB
            continue
        print(color(f"\n▶ {root.name}  ({human(size)})", C.BOLD))
        rows = scan_top_dirs(root, depth=1, limit=8)
        _print_scan_rows(rows)
    print(color("\nTip: heaviest culprits are usually Chrome/Slack/Spotify/Docker Application Support, plus iCloud cache in Mobile Documents.", C.DIM))

# ---------- Cleanup engine -------------------------------------------------

@dataclass
class Plan:
    items: list[tuple[Target, int]] = field(default_factory=list)  # (target, bytes)

    @property
    def total(self) -> int:
        return sum(b for _, b in self.items)

def build_plan(targets: list[Target]) -> Plan:
    plan = Plan()
    for t in targets:
        if not t.path.exists():
            continue
        size = du_bytes(t.path)
        if size > 0:
            plan.items.append((t, size))
    plan.items.sort(key=lambda x: -x[1])
    return plan

def show_plan(plan: Plan, title: str):
    print(color(f"\n{title}", C.BOLD + C.CYAN))
    if not plan.items:
        print(color("  Nothing to clean — paths empty or missing.", C.DIM))
        return
    for t, size in plan.items:
        note = color(f"  ({t.note})", C.DIM) if t.note else ""
        print(f"  {color(human(size).rjust(10), C.YELLOW)}  {t.label}{note}")
        print(color(f"            └─ {t.path}", C.DIM))
    print(color(f"\n  Total reclaimable: {human(plan.total)}", C.BOLD + C.GREEN))

def move_to_trash(path: Path) -> bool:
    """Move path to ~/.Trash, preserving name (with disambiguation)."""
    if not path.exists():
        return False
    TRASH.mkdir(exist_ok=True)
    dest = TRASH / path.name
    n = 1
    while dest.exists():
        dest = TRASH / f"{path.name} ({n})"
        n += 1
    try:
        shutil.move(str(path), str(dest))
        return True
    except (OSError, shutil.Error) as e:
        print(color(f"    ✗ {path}: {e}", C.RED))
        return False

def clean_target(t: Target) -> int:
    """Execute one target. Returns bytes freed (approximate — size measured before)."""
    if not t.path.exists():
        return 0
    freed = du_bytes(t.path)
    if t.mode == "dir":
        ok = move_to_trash(t.path)
        return freed if ok else 0
    # contents mode: move each child into Trash
    any_ok = False
    for child in t.path.iterdir():
        if move_to_trash(child):
            any_ok = True
    return freed if any_ok else 0

def execute_plan(plan: Plan) -> int:
    total_freed = 0
    for t, _size in plan.items:
        print(color(f"  → {t.label}...", C.CYAN), end=" ", flush=True)
        freed = clean_target(t)
        total_freed += freed
        print(color(f"freed ~{human(freed)}", C.GREEN))
    return total_freed

# ---------- IDE / Electron-app cache cleanup ------------------------------

# Subdirs that are safe to delete inside Electron/Chromium apps — they regenerate
ELECTRON_CACHE_SUBS = (
    "Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache",
    "ShaderCache", "Service Worker", "CachedData", "CachedExtensions",
    "CachedExtensionVSIXs", "logs", "Crashpad",
)

# JetBrains per-product cache subdirs
JETBRAINS_CACHE_SUBS = ("caches", "log", "index", "tmp", "system/caches", "system/log", "system/index")

def build_ide_targets() -> list[Target]:
    targets: list[Target] = []
    appsup = HOME / "Library/Application Support"

    # JetBrains (IntelliJ, PyCharm, GoLand, WebStorm, …)
    jb_root = appsup / "JetBrains"
    if jb_root.exists():
        for product in sorted(jb_root.iterdir()):
            if not product.is_dir():
                continue
            for sub in JETBRAINS_CACHE_SUBS:
                p = product / sub
                if p.exists():
                    targets.append(Target(f"JetBrains {product.name} / {sub}", p, "contents"))
    jb_cache = HOME / "Library/Caches/JetBrains"
    if jb_cache.exists():
        targets.append(Target("JetBrains shared caches", jb_cache, "contents"))

    # VS Code / Cursor / Kiro / Claude desktop / dyad / Lark — all Electron
    for app_name in ("Code", "Cursor", "Kiro", "Claude", "dyad", "LarkInternational", "Slack"):
        root = appsup / app_name
        if not root.exists():
            continue
        for sub in ELECTRON_CACHE_SUBS:
            p = root / sub
            if p.exists():
                targets.append(Target(f"{app_name} / {sub}", p, "contents"))

    # Chrome — per-profile cache subdirs (NOT the profile root, which has cookies/history)
    chrome_root = appsup / "Google/Chrome"
    if chrome_root.exists():
        for profile in sorted(chrome_root.iterdir()):
            if not profile.is_dir() or profile.name.startswith("."):
                continue
            for sub in ("Cache", "Code Cache", "GPUCache", "Service Worker"):
                p = profile / sub
                if p.exists():
                    targets.append(Target(f"Chrome [{profile.name}] / {sub}", p, "contents"))

    return targets

def action_ide_caches():
    targets = build_ide_targets()
    if not targets:
        print(color("\nNo IDE/Electron app caches found.", C.DIM))
        return
    plan = build_plan(targets)
    show_plan(plan, "🧠 IDE & Electron-app caches — preview")
    if not plan.items:
        return
    print(color("\n  These subdirs are regenerated by the apps on next launch.", C.DIM))
    print(color("  User data (history, settings, extensions) is NOT touched.", C.DIM))
    if not confirm("Proceed?"):
        print(color("  Cancelled.", C.DIM))
        return
    print()
    freed = execute_plan(plan)
    print(color(f"\n✓ Freed ~{human(freed)}.", C.BOLD + C.GREEN))

# ---------- Simulator cleanup (via xcrun) ----------------------------------

def clean_unavailable_simulators() -> str:
    if not shutil.which("xcrun"):
        return "xcrun not found (Xcode CLI tools missing)"
    try:
        out = subprocess.run(
            ["xcrun", "simctl", "delete", "unavailable"],
            capture_output=True, text=True, timeout=120,
        )
        msg = (out.stdout + out.stderr).strip() or "done"
        return msg
    except subprocess.TimeoutExpired:
        return "timed out"

# ---------- Menu actions ---------------------------------------------------

def confirm(prompt: str) -> bool:
    ans = input(color(f"\n{prompt} [y/N]: ", C.YELLOW)).strip().lower()
    return ans in ("y", "yes")

def run_cleanup(title: str, targets: list[Target]):
    plan = build_plan(targets)
    show_plan(plan, title)
    if not plan.items:
        return
    print(color("\n  Files will be moved to ~/.Trash (restorable until you empty it).", C.DIM))
    if not confirm("Proceed?"):
        print(color("  Cancelled.", C.DIM))
        return
    print()
    freed = execute_plan(plan)
    print(color(f"\n✓ Freed ~{human(freed)}. Empty Trash to reclaim space.", C.BOLD + C.GREEN))

def action_caches():
    run_cleanup("🧹 Caches & temp files — preview", SAFE_CACHES + BROWSER_CACHES)

def action_xcode():
    run_cleanup("🔨 Xcode safe junk — preview", XCODE_SAFE)
    print(color("\n— Riskier items (require separate confirm) —", C.YELLOW))
    plan = build_plan(XCODE_RISKY)
    show_plan(plan, "⚠  Xcode risky items — preview")
    if plan.items and confirm("Also clean the risky items above?"):
        print()
        freed = execute_plan(plan)
        print(color(f"\n✓ Freed extra ~{human(freed)}.", C.BOLD + C.GREEN))

    if shutil.which("xcrun"):
        if confirm("Remove unavailable iOS Simulators (xcrun simctl delete unavailable)?"):
            msg = clean_unavailable_simulators()
            print(color(f"  {msg}", C.DIM))

def action_all_dry():
    print(color("\n🔍 Dry-run — nothing will be deleted\n", C.BOLD + C.MAGENTA))
    for title, group in [
        ("Caches & temp files", SAFE_CACHES + BROWSER_CACHES),
        ("Xcode safe junk",     XCODE_SAFE),
        ("Xcode risky items",   XCODE_RISKY),
    ]:
        plan = build_plan(group)
        show_plan(plan, title)
    print()

def action_empty_trash():
    # Use osascript so Finder (which has TCC access to ~/.Trash) does the work
    print(color("\nEmptying Trash via Finder...", C.DIM))
    if not confirm("Permanently empty Trash?"):
        print(color("  Cancelled.", C.DIM))
        return
    try:
        result = subprocess.run(
            ["osascript", "-e", 'tell application "Finder" to empty trash'],
            capture_output=True, text=True, timeout=300,
        )
        if result.returncode == 0:
            print(color("✓ Trash emptied.", C.GREEN))
        else:
            err = (result.stderr or result.stdout).strip()
            print(color(f"✗ Finder said: {err}", C.RED))
            print(color("  Tip: open Finder → right-click Trash → Empty Trash.", C.DIM))
    except subprocess.TimeoutExpired:
        print(color("✗ Empty Trash timed out. Try emptying from Finder manually.", C.RED))

def action_legacy():
    run_cleanup("🗑  Legacy / unused dev tools — preview", LEGACY_TARGETS)

def action_orbstack_guide():
    print(color("\n🐳 OrbStack cleanup guide\n", C.BOLD + C.CYAN))
    orb_dir = HOME / "Library/Group Containers/HUAQ24HBR6.dev.orbstack"
    size = du_bytes(orb_dir) if orb_dir.exists() else 0
    if not orb_dir.exists():
        print(color("  OrbStack data not found.", C.DIM))
        return
    print(f"  Current OrbStack data size: {color(human(size), C.YELLOW)}")
    print(color("\n  These commands reclaim space WITHOUT losing your active containers/VMs:", C.DIM))
    print(color("\n    # Show what's using space:", C.DIM))
    print(color("    orb list && docker system df", C.BOLD))
    print(color("\n    # Prune unused Docker objects (images, build cache, networks):", C.DIM))
    print(color("    docker system prune -a --volumes", C.BOLD))
    print(color("\n    # Prune unused build cache only (safer):", C.DIM))
    print(color("    docker builder prune -a", C.BOLD))
    print(color("\n    # List & delete unused VMs:", C.DIM))
    print(color("    orb list machines", C.BOLD))
    print(color("    orb delete <machine-name>", C.BOLD))
    print(color("\n  Or open OrbStack app → Settings → Resources → click 'Reclaim disk space'.", C.DIM))
    if shutil.which("docker"):
        print()
        if confirm("Run `docker system df` now to show what's taking space?"):
            subprocess.run(["docker", "system", "df"])

# ---------- Main loop ------------------------------------------------------

MENU = f"""
{color('╭─ Mac Optimizer ─────────────────────────╮', C.CYAN)}
{color('│', C.CYAN)}  1. Scan disk usage                      {color('│', C.CYAN)}
{color('│', C.CYAN)}  2. Clean caches & temp files            {color('│', C.CYAN)}
{color('│', C.CYAN)}  3. Clean Xcode / iOS Simulator junk     {color('│', C.CYAN)}
{color('│', C.CYAN)}  4. Preview ALL (dry-run, no deletion)   {color('│', C.CYAN)}
{color('│', C.CYAN)}  5. Empty Trash                          {color('│', C.CYAN)}
{color('│', C.CYAN)}  6. Deep dive into ~/Library             {color('│', C.CYAN)}
{color('│', C.CYAN)}  7. Clean IDE & Electron-app caches      {color('│', C.CYAN)}
{color('│', C.CYAN)}  8. Clean legacy dev tools (Xamarin, …)  {color('│', C.CYAN)}
{color('│', C.CYAN)}  9. OrbStack cleanup guide               {color('│', C.CYAN)}
{color('│', C.CYAN)}  q. Quit                                 {color('│', C.CYAN)}
{color('╰─────────────────────────────────────────╯', C.CYAN)}
"""

ACTIONS = {
    "1": action_scan,
    "2": action_caches,
    "3": action_xcode,
    "4": action_all_dry,
    "5": action_empty_trash,
    "6": action_library_deep_dive,
    "7": action_ide_caches,
    "8": action_legacy,
    "9": action_orbstack_guide,
}

def main():
    if sys.platform != "darwin":
        print(color("This tool is designed for macOS only.", C.RED))
        sys.exit(1)
    while True:
        print(MENU)
        choice = input(color("Choose: ", C.BOLD)).strip().lower()
        if choice in ("q", "quit", "exit"):
            print(color("Bye 👋", C.DIM))
            return
        fn = ACTIONS.get(choice)
        if not fn:
            print(color("Unknown choice.", C.RED))
            continue
        try:
            fn()
        except KeyboardInterrupt:
            print(color("\n  Interrupted.", C.DIM))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(color("\nBye 👋", C.DIM))
