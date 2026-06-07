#!/usr/bin/env python3
"""macOS Threat Scanner — heuristic scan for persistence, hijacking, suspicious binaries.

Stdlib-only, read-only (no auto-action). Heuristic — flag findings for human review.
Not a replacement for commercial AV; complements Apple's XProtect + tools like
KnockKnock (Objective-See) for deeper inspection.
"""

from __future__ import annotations

import os
import plistlib
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

HOME = Path.home()
NOW = time.time()
DAY = 86400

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
    "info": color("ℹ", C.CYAN),
    "warn": color("⚠", C.YELLOW),
    "fail": color("✗", C.RED),
}

SEVERITY_RANK = {"fail": 0, "warn": 1, "info": 2, "ok": 3}

# ---------- Finding model --------------------------------------------------

@dataclass
class Finding:
    name: str
    status: str           # "ok" | "info" | "warn" | "fail"
    message: str
    details: list[str] = field(default_factory=list)
    inspect_cmds: list[str] = field(default_factory=list)   # how to investigate further

    def print_(self):
        print(f"{ICON[self.status]} {color(self.name, C.BOLD)} — {self.message}")
        for d in self.details:
            print(color(f"    {d}", C.DIM))
        for c in self.inspect_cmds:
            print(color(f"    $ {c}", C.BLUE))

# ---------- Helpers --------------------------------------------------------

def sh(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"

def is_codesigned(path: Path) -> bool | None:
    """True = signed & valid, False = unsigned/invalid, None = not applicable / can't check."""
    if not path.exists() or not path.is_file():
        return None
    rc, _, err = sh(["codesign", "-v", "--strict", str(path)], timeout=10)
    if rc == 0:
        return True
    if "not signed" in err.lower() or "code object is not signed" in err.lower():
        return False
    if "invalid" in err.lower():
        return False
    return None

# ---------- Whitelists ----------------------------------------------------

# Common legitimate LaunchAgent/Daemon label prefixes — drastically reduces FPs
TRUSTED_LABEL_PREFIXES = (
    "com.apple.", "com.google.", "com.microsoft.", "com.adobe.",
    "com.docker.", "dev.orbstack.", "com.spotify.", "com.dropbox.",
    "com.jetbrains.", "com.intellij.", "com.github.", "com.zoom.",
    "com.slack.", "com.skype.", "com.cisco.", "us.zoom.",
    "homebrew.", "com.brew.",
    "org.python.", "org.openjdk.", "org.nodejs.",
    "io.brave.", "org.mozilla.", "com.brave.",
    "com.macpaw.", "com.objective-see.",
    "com.electron.", "com.vscode.", "com.cursor.",
    "com.parallels.", "com.vmware.", "com.utm.",
    "com.canonical.", "com.tailscale.",
    "com.amazon.", "com.aws.",
    "1password.", "com.agilebits.",
    "com.tencent.", "com.zalo.",
    "com.larksuite.", "com.bytedance.",
    "com.anthropic.", "anthropic.",
    "ai.dyad.", "com.dyad.",
    "com.amazonaws.codewhisperer.kiro.",  # Kiro IDE
    "com.avg.", "com.avast.",              # AVG / Avast AV
    "com.grammarly.",                       # Grammarly
    "com.canva.",                           # Canva
    "com.logitech.", "com.razer.",          # peripherals
    "com.crashplan.", "com.code42.",        # backup
    "ai.openclaw.",                         # OpenClaw — personal AI assistant
)

# Paths considered "normal" for binaries
TRUSTED_BIN_PREFIXES = (
    "/Applications/", "/System/", "/usr/", "/Library/Apple/",
    "/opt/homebrew/", "/usr/local/", "/Library/Frameworks/",
    "/Library/PrivilegedHelperTools/",
    str(HOME / "Applications") + "/",
    str(HOME / ".cargo/bin/"), str(HOME / ".rustup/"),
    str(HOME / ".npm/"), str(HOME / ".nvm/"),
    str(HOME / ".pyenv/"), str(HOME / ".rbenv/"),
    str(HOME / ".cache/"),  # caches are noisy but usually safe
)

SUSPICIOUS_BIN_DIRS = (
    "/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp",
)

def is_trusted_label(label: str) -> bool:
    if not label:
        return False
    return any(label.startswith(p) for p in TRUSTED_LABEL_PREFIXES)

def is_trusted_path(path: str) -> bool:
    if not path:
        return False
    return any(path.startswith(p) for p in TRUSTED_BIN_PREFIXES)

# ---------- Section 1: System security posture ---------------------------

def check_sip() -> Finding:
    rc, out, _ = sh(["csrutil", "status"])
    enabled = "enabled" in out.lower() and "disabled" not in out.lower()
    if enabled:
        return Finding("SIP (System Integrity Protection)", "ok", "enabled")
    return Finding("SIP", "fail", "DISABLED — kernel-level protection off, malware can persist deeply",
                   details=["Re-enable: reboot to Recovery → Terminal → `csrutil enable` → reboot"])

def check_gatekeeper() -> Finding:
    rc, out, _ = sh(["spctl", "--status"])
    if "assessments enabled" in out.lower():
        return Finding("Gatekeeper", "ok", "enabled — unsigned apps are blocked by default")
    return Finding("Gatekeeper", "warn", "disabled — unsigned apps run freely",
                   details=["Enable: System Settings → Privacy & Security → Allow apps from: App Store & Identified Developers"])

def check_filevault() -> Finding:
    rc, out, _ = sh(["fdesetup", "status"])
    if "On" in out:
        return Finding("FileVault disk encryption", "ok", "ON — drive encrypted at rest")
    return Finding("FileVault", "warn", "OFF — drive not encrypted; physical theft = full data exposure",
                   details=["Enable: System Settings → Privacy & Security → FileVault → Turn On"])

FIREWALL_NAME = "Application Firewall"

def check_firewall() -> Finding:
    rc, out, _ = sh(["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"])
    try:
        state = int(out.strip())
    except (ValueError, AttributeError):
        return Finding(
            FIREWALL_NAME, "info",
            "could not read state (modern macOS restricts /Library/Preferences/com.apple.alf — needs sudo)",
            inspect_cmds=["sudo defaults read /Library/Preferences/com.apple.alf globalstate",
                          "System Settings → Network → Firewall"],
        )
    if state == 0:
        return Finding(FIREWALL_NAME, "warn", "OFF — incoming connections not filtered",
                       details=["Enable: System Settings → Network → Firewall → Turn On"])
    if state == 1:
        return Finding(FIREWALL_NAME, "ok", "ON (allow signed software)")
    if state == 2:
        return Finding(FIREWALL_NAME, "ok", "ON (essential services only)")
    return Finding(FIREWALL_NAME, "info", f"state={state}")

def check_xprotect_version() -> Finding:
    """XProtect = Apple's built-in malware definition database."""
    paths = [
        Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.meta.plist"),
        Path("/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.meta.plist"),
    ]
    for p in paths:
        if not p.exists():
            continue
        try:
            with p.open("rb") as fh:
                meta = plistlib.load(fh)
            version = meta.get("Version", "unknown")
            mtime = p.stat().st_mtime
            age_days = (NOW - mtime) / DAY
            if age_days > 30:
                return Finding("XProtect malware definitions", "warn",
                               f"version {version}, but updated {age_days:.0f} days ago",
                               details=["Updates normally arrive every few days. Stale defs miss recent threats.",
                                        "Force update: `softwareupdate --background`"])
            return Finding("XProtect malware definitions", "ok",
                           f"version {version}, updated {age_days:.0f} days ago")
        except (OSError, plistlib.InvalidFileException):
            continue
    return Finding("XProtect", "info", "could not read XProtect meta.plist")

# ---------- Section 2: Persistence mechanisms ----------------------------

LAUNCH_DIRS = [
    (HOME / "Library/LaunchAgents", "user agent"),
    (Path("/Library/LaunchAgents"), "system agent"),
    (Path("/Library/LaunchDaemons"), "system daemon"),
]

def parse_plist(path: Path) -> dict | None:
    """Parse a .plist file. Falls back to `plutil` for files Python rejects but Apple accepts
    (e.g. plists missing the XML declaration — common from third-party installers)."""
    try:
        with path.open("rb") as fh:
            return plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        pass
    rc, out, _ = sh(["plutil", "-convert", "json", "-o", "-", str(path)], timeout=10)
    if rc != 0 or not out.strip():
        return None
    try:
        import json
        return json.loads(out)
    except ValueError:
        return None

def extract_program(plist: dict) -> str:
    """Get the binary path that a launchd plist runs."""
    if "Program" in plist:
        return str(plist["Program"])
    args = plist.get("ProgramArguments") or []
    if args and isinstance(args, list):
        return str(args[0])
    return ""

@dataclass
class LaunchdEntry:
    path: Path
    kind: str
    label: str
    program: str
    age_days: float
    reasons: list[str] = field(default_factory=list)

    @property
    def severity(self) -> str:
        if any("temp dir" in r or "unsigned" in r for r in self.reasons):
            return "fail"
        return "warn" if self.reasons else "info"

def _binary_reasons(program: str) -> list[str]:
    """Heuristic flags for the binary a launchd job runs."""
    if any(program.startswith(s) for s in SUSPICIOUS_BIN_DIRS):
        return [f"binary in temp dir: {program}"]
    if not program or is_trusted_path(program):
        return []
    if not Path(program).exists():
        return [f"binary does not exist: {program}"]
    if is_codesigned(Path(program)) is False:
        return [f"unsigned binary: {program}"]
    return []

def _evaluate_launchd(entry: Path, kind: str) -> LaunchdEntry | None:
    """Parse + score one plist. Returns None for trusted entries with no flags."""
    plist = parse_plist(entry)
    age_days = (NOW - entry.stat().st_mtime) / DAY
    if plist is None:
        e = LaunchdEntry(entry, kind, entry.stem, "", age_days)
        e.reasons.append("could not parse plist")
        return e
    label = plist.get("Label") or entry.stem  # filename fallback for empty plists
    program = extract_program(plist)
    if is_trusted_label(label):
        return None  # whitelist hit — nothing to report
    reasons: list[str] = _binary_reasons(program)
    if age_days < 30:
        reasons.append(f"plist created/modified {age_days:.0f} days ago")
    if re.fullmatch(r"[a-f0-9]{8,}", label, re.I):
        reasons.append(f"random-looking label: {label}")
    return LaunchdEntry(entry, kind, label, program, age_days, reasons)

def _scan_launchd_dir(root: Path, kind: str) -> tuple[list[LaunchdEntry], Finding | None, int]:
    """Returns (entries, permission_error_finding, total_plists_scanned)."""
    if not root.exists() or not root.is_dir():
        return [], None, 0
    try:
        all_entries = list(root.iterdir())
    except PermissionError:
        return [], Finding(
            f"Launchd: {root}", "info",
            "permission denied — needs sudo to inspect",
            inspect_cmds=[f"sudo ls -la {root}"],
        ), 0
    results, total = [], 0
    for entry in all_entries:
        if entry.suffix != ".plist":
            continue
        total += 1
        ev = _evaluate_launchd(entry, kind)
        if ev is not None:
            results.append(ev)
    return results, None, total

def _render_suspicious(items: list[LaunchdEntry]) -> Finding:
    details: list[str] = []
    for e in items:
        details.append(f"  ▸ [{e.kind}] {e.path.name}")
        details.append(f"      Label:   {e.label or '(?)'}")
        if e.program:
            details.append(f"      Program: {e.program}")
        details.append(f"      Flags:   {'; '.join(e.reasons)}")
    sev = "fail" if any(e.severity == "fail" for e in items) else "warn"
    return Finding(
        "Launchd: suspicious entries", sev,
        f"{len(items)} entry/entries with red flags",
        details=details,
        inspect_cmds=[
            "plutil -p <path-to-plist>     # show contents",
            "codesign -dvvv <binary>        # check signature",
            "launchctl print gui/$(id -u)/<Label>   # runtime state",
        ],
    )

def _render_info(items: list[LaunchdEntry]) -> Finding:
    lines = [f"  • [{e.kind}] {e.path.name}  → {e.label or '(no label)'}" for e in items[:15]]
    if len(items) > 15:
        lines.append(f"  … +{len(items)-15} more")
    return Finding(
        "Launchd: unfamiliar but not red-flagged", "info",
        f"{len(items)} entry/entries — review names if you don't recognize them",
        details=lines,
        inspect_cmds=["plutil -p <path-to-plist>"],
    )

def check_launchd_persistence() -> list[Finding]:
    findings: list[Finding] = []
    all_entries: list[LaunchdEntry] = []
    total = 0
    for root, kind in LAUNCH_DIRS:
        entries, err_finding, n = _scan_launchd_dir(root, kind)
        all_entries.extend(entries)
        total += n
        if err_finding:
            findings.append(err_finding)

    if total == 0 and not findings:
        return [Finding("Launchd persistence", "ok", "no launchd plists in user-writable locations")]

    suspicious = [e for e in all_entries if e.reasons]
    info_only = [e for e in all_entries if not e.reasons]

    if suspicious:
        findings.append(_render_suspicious(suspicious))
    else:
        findings.append(Finding(
            "Launchd: suspicious entries", "ok",
            f"scanned {total} launchd plist(s) — none triggered red-flag heuristics",
        ))
    if info_only:
        findings.append(_render_info(info_only))
    return findings

def check_login_items() -> Finding:
    rc, out, _ = sh(["osascript", "-e",
                     'tell application "System Events" to get the name of every login item'])
    items = [s.strip() for s in out.replace("\n", ",").split(",") if s.strip()]
    if not items:
        return Finding("Login items", "ok", "no user login items configured")
    return Finding("Login items", "info",
                   f"{len(items)} login item(s) — review unfamiliar names",
                   details=[f"  • {i}" for i in items],
                   inspect_cmds=['System Settings → General → Login Items'])

def check_cron_jobs() -> Finding:
    rc, out, _ = sh(["crontab", "-l"])
    if rc != 0 or not out.strip():
        return Finding("Cron jobs (user)", "ok", "no user cron jobs")
    lines = [l for l in out.splitlines() if l.strip() and not l.strip().startswith("#")]
    return Finding("Cron jobs (user)", "info" if lines else "ok",
                   f"{len(lines)} cron job(s) — review what they run",
                   details=[f"  ▸ {l}" for l in lines[:10]],
                   inspect_cmds=["crontab -l"])

def check_login_hooks() -> Finding:
    """Deprecated but still exploited — LoginHook/LogoutHook in com.apple.loginwindow."""
    rc, out, _ = sh(["defaults", "read", "com.apple.loginwindow", "LoginHook"])
    if rc == 0 and out.strip():
        return Finding("LoginHook (legacy persistence)", "fail",
                       f"LoginHook set: {out.strip()}",
                       details=["Legacy hook executes at login. Almost no legitimate app uses this anymore."],
                       inspect_cmds=["sudo defaults delete com.apple.loginwindow LoginHook"])
    return Finding("LoginHook", "ok", "no legacy LoginHook configured")

# ---------- Section 3: Network hijacking indicators ----------------------

def check_hosts_file() -> Finding:
    hosts = Path("/etc/hosts")
    if not hosts.exists():
        return Finding("/etc/hosts", "info", "missing /etc/hosts")
    try:
        content = hosts.read_text(errors="ignore")
    except OSError as e:
        return Finding("/etc/hosts", "info", f"could not read: {e}")
    suspicious_lines = []
    for line in content.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        ip = parts[0]
        hosts_listed = parts[1:]
        # Default entries
        if ip in ("127.0.0.1", "::1", "fe80::1%lo0"):
            if all(h in ("localhost", "broadcasthost") or h.endswith(".local") for h in hosts_listed):
                continue
        if ip == "255.255.255.255" and hosts_listed == ["broadcasthost"]:
            continue
        # Flag if redirecting popular domains to non-localhost
        for h in hosts_listed:
            if any(d in h.lower() for d in ("google.com", "facebook.com", "apple.com", "icloud.com",
                                             "github.com", "microsoft.com", "anthropic.com")):
                suspicious_lines.append(line)
                break
        else:
            # Other custom entries — log as info
            suspicious_lines.append(line)
    if not suspicious_lines:
        return Finding("/etc/hosts", "ok", "only default entries")
    # If any redirect popular domain → warn; otherwise info
    has_popular = any(any(d in l.lower() for d in ("google", "facebook", "apple.com", "github"))
                      for l in suspicious_lines)
    return Finding("/etc/hosts", "warn" if has_popular else "info",
                   f"{len(suspicious_lines)} non-default entry/entries",
                   details=[f"  ▸ {l}" for l in suspicious_lines[:10]],
                   inspect_cmds=["sudo cat /etc/hosts"])

def check_dns_settings() -> Finding:
    rc, out, _ = sh(["scutil", "--dns"])
    # Extract nameservers
    nameservers = re.findall(r"nameserver\[\d+\]\s*:\s*([^\s]+)", out)
    nameservers = list(dict.fromkeys(nameservers))  # dedupe, preserve order
    if not nameservers:
        return Finding("DNS resolvers", "info", "could not detect nameservers")
    # Known-good resolvers
    known = {
        "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
        "8.8.8.8": "Google", "8.8.4.4": "Google",
        "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
        "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    }
    rendered = []
    unknown = []
    for ns in nameservers[:6]:
        if ns in known:
            rendered.append(f"{ns} ({known[ns]})")
        elif ns.startswith(("192.168.", "10.", "172.", "fe80:", "fd")):
            rendered.append(f"{ns} (LAN router)")
        else:
            rendered.append(ns)
            unknown.append(ns)
    sev = "info" if unknown else "ok"
    msg = f"{len(nameservers)} resolver(s): " + ", ".join(rendered[:4])
    return Finding("DNS resolvers", sev, msg,
                   details=[f"Unknown public DNS — verify you set these intentionally: {', '.join(unknown)}"]
                            if unknown else [],
                   inspect_cmds=["scutil --dns | head -40"])

def check_proxy_settings() -> Finding:
    rc, out, _ = sh(["scutil", "--proxy"])
    if not out.strip():
        return Finding("Proxy settings", "info", "no proxy info available")
    # Look for any "Enable = 1"
    enabled_types = []
    for proto in ("HTTP", "HTTPS", "FTP", "SOCKS", "Gopher"):
        if re.search(rf"{proto}Enable\s*:\s*1", out):
            enabled_types.append(proto)
    if not enabled_types:
        return Finding("Proxy settings", "ok", "no proxies enabled")
    # Could be legit (VPN, corporate) — flag as info, not warn
    return Finding("Proxy settings", "info",
                   f"proxy enabled: {', '.join(enabled_types)} — verify intentional",
                   inspect_cmds=["scutil --proxy"])

def check_config_profiles() -> Finding:
    rc, out, _ = sh(["profiles", "list"])
    if "There are no configuration profiles installed" in out:
        return Finding("Configuration profiles", "ok", "none installed")
    if rc != 0:
        # often needs sudo
        return Finding("Configuration profiles", "info",
                       "needs sudo to list — run manually if you suspect a profile",
                       inspect_cmds=["sudo profiles list"])
    # Count attributes
    profiles = [l.strip() for l in out.splitlines() if "attribute:" in l]
    if profiles:
        return Finding("Configuration profiles", "warn",
                       f"{len(profiles)} profile(s) installed — review if not from your employer/MDM",
                       details=profiles[:10],
                       inspect_cmds=["sudo profiles list"])
    return Finding("Configuration profiles", "ok", "none flagged")

# ---------- Section 4: Suspicious files & binaries -----------------------

def check_temp_executables() -> Finding:
    suspicious = []
    for d in SUSPICIOUS_BIN_DIRS:
        root = Path(d)
        if not root.exists():
            continue
        try:
            for entry in root.iterdir():
                # We only care about executables — files with x bit
                try:
                    if entry.is_file() and os.access(entry, os.X_OK):
                        suspicious.append(entry)
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            continue
    if not suspicious:
        return Finding("Executables in temp dirs", "ok", "none found")
    return Finding("Executables in temp dirs", "warn",
                   f"{len(suspicious)} executable(s) in /tmp or /var/tmp",
                   details=[f"  ▸ {p}" for p in suspicious[:10]] +
                           ([f"  … +{len(suspicious)-10} more"] if len(suspicious) > 10 else []),
                   inspect_cmds=["file <path>", "codesign -dvvv <path>"])

def check_authorized_keys() -> Finding:
    ssh_dir = HOME / ".ssh"
    auth = ssh_dir / "authorized_keys"
    if not auth.exists():
        return Finding("SSH authorized_keys", "ok", "no ~/.ssh/authorized_keys file")
    try:
        lines = [l for l in auth.read_text(errors="ignore").splitlines()
                 if l.strip() and not l.strip().startswith("#")]
    except OSError as e:
        return Finding("SSH authorized_keys", "info", f"could not read: {e}")
    if not lines:
        return Finding("SSH authorized_keys", "ok", "file present but empty")
    # Show key types + truncated fingerprints
    summary = []
    for l in lines:
        parts = l.split()
        ktype = parts[0] if parts else "?"
        comment = parts[-1] if len(parts) > 2 else "(no comment)"
        summary.append(f"  ▸ {ktype}  …  {comment}")
    return Finding("SSH authorized_keys", "info",
                   f"{len(lines)} key(s) authorized for SSH login — verify each is yours",
                   details=summary,
                   inspect_cmds=[f"cat {auth}"])

def check_remote_services() -> list[Finding]:
    findings = []
    # SSH (Remote Login)
    rc, out, _ = sh(["systemsetup", "-getremotelogin"])
    if "On" in out:
        findings.append(Finding("SSH (Remote Login)", "warn",
                                "ON — anyone with creds + network access can SSH in",
                                inspect_cmds=["sudo systemsetup -setremotelogin off"]))
    else:
        findings.append(Finding("SSH (Remote Login)", "ok", "off"))
    # Screen sharing
    rc, out, _ = sh(["launchctl", "list", "com.apple.screensharing"])
    if rc == 0 and "PID" in out:
        findings.append(Finding("Screen Sharing", "warn",
                                "ENABLED — VNC port 5900 exposed",
                                inspect_cmds=["System Settings → General → Sharing → Screen Sharing"]))
    else:
        findings.append(Finding("Screen Sharing", "ok", "off"))
    return findings

def check_recent_app_support_dirs() -> Finding:
    """Hidden directories in ~/Library/Application Support — sometimes malware hides here."""
    appsup = HOME / "Library/Application Support"
    if not appsup.exists():
        return Finding("Hidden dirs in Application Support", "ok", "Application Support not found")
    hidden = []
    try:
        for entry in appsup.iterdir():
            # Hidden DIRECTORIES only — .DS_Store and similar dotfiles are not persistence vectors
            if entry.name.startswith(".") and entry.is_dir() and not entry.is_symlink():
                hidden.append(entry)
    except OSError:
        return Finding("Hidden dirs in Application Support", "info", "cannot list")
    if not hidden:
        return Finding("Hidden dirs in Application Support", "ok",
                       "no hidden directories in ~/Library/Application Support")
    return Finding("Hidden dirs in Application Support", "warn",
                   f"{len(hidden)} hidden entry/entries — unusual; review",
                   details=[f"  ▸ {p.name}" for p in hidden[:10]],
                   inspect_cmds=[f"ls -la ~/Library/Application\\ Support/.<name>"])

# ---------- Orchestration -------------------------------------------------

SECTIONS = [
    ("System security posture", [
        check_sip, check_gatekeeper, check_filevault, check_firewall, check_xprotect_version,
    ]),
    ("Persistence mechanisms", [
        check_launchd_persistence,  # returns list
        check_login_items, check_cron_jobs, check_login_hooks,
    ]),
    ("Network hijacking indicators", [
        check_hosts_file, check_dns_settings, check_proxy_settings, check_config_profiles,
    ]),
    ("Suspicious files & binaries", [
        check_temp_executables, check_authorized_keys,
        check_remote_services,   # returns list
        check_recent_app_support_dirs,
    ]),
]

def run_check(fn) -> list[Finding]:
    try:
        result = fn()
    except Exception as e:
        return [Finding(fn.__name__, "info", f"check failed ({type(e).__name__}: {e})")]
    if isinstance(result, list):
        return result
    return [result]

def main():
    if sys.platform != "darwin":
        print(color("This tool is for macOS only.", C.RED))
        sys.exit(1)

    print(color("\n🛡  macOS Threat Scanner", C.BOLD + C.MAGENTA))
    print(color("Heuristic scan — flags items for HUMAN REVIEW. Not a replacement for commercial AV.\n", C.DIM))

    all_findings: list[tuple[str, Finding]] = []
    for section_name, checks in SECTIONS:
        print(color(f"━━━ {section_name} " + "━" * (44 - len(section_name)), C.CYAN))
        for fn in checks:
            print(color(f"  · {fn.__name__}...", C.DIM), flush=True)
            findings = run_check(fn)
            for f in findings:
                all_findings.append((section_name, f))
        print()

    # ===== Print findings grouped by section, sorted by severity =====
    print(color("═" * 60, C.CYAN))
    print(color("Findings (sorted: ✗ critical → ⚠ warning → ℹ info → ✓ ok)", C.BOLD + C.CYAN))
    print(color("═" * 60, C.CYAN))

    current_section = None
    for section, f in sorted(all_findings, key=lambda x: (
        [s[0] for s in SECTIONS].index(x[0]), SEVERITY_RANK.get(x[1].status, 99)
    )):
        if section != current_section:
            print(color(f"\n▾ {section}", C.BOLD))
            current_section = section
        f.print_()

    # ===== Summary =====
    counts = {"ok": 0, "info": 0, "warn": 0, "fail": 0}
    for _, f in all_findings:
        counts[f.status] += 1
    print()
    print(color("═" * 60, C.CYAN))
    print(f"  {ICON['ok']} {counts['ok']} ok    "
          f"{ICON['info']} {counts['info']} info    "
          f"{ICON['warn']} {counts['warn']} warning    "
          f"{ICON['fail']} {counts['fail']} critical")
    print(color("═" * 60, C.CYAN))

    if counts["fail"] > 0:
        print(color("\n  ✗ Critical items found — review IMMEDIATELY:", C.BOLD + C.RED))
        for _, f in all_findings:
            if f.status == "fail":
                print(color(f"     • {f.name}: {f.message}", C.RED))
    elif counts["warn"] > 0:
        print(color("\n  ⚠ Items worth reviewing:", C.BOLD + C.YELLOW))
        for _, f in all_findings:
            if f.status == "warn":
                print(color(f"     • {f.name}: {f.message}", C.YELLOW))
    else:
        print(color("\n  ✓ No red flags. System security posture looks normal.", C.GREEN))

    print(color("\nFor deeper inspection (free, signed by Apple-notarized devs):", C.DIM))
    print(color("  • KnockKnock — persistence scanner (https://objective-see.org/products/knockknock.html)", C.DIM))
    print(color("  • BlockBlock — real-time persistence monitor", C.DIM))
    print(color("  • LuLu — outbound firewall to spot phone-home behavior", C.DIM))
    print(color("\nThis scan is heuristic. False positives are common — verify before acting.", C.DIM))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(color("\nInterrupted.", C.DIM))
