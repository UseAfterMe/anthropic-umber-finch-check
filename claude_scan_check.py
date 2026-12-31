#!/usr/bin/env python3
"""Did Claude Desktop's "Umber Finch" device check run on this computer?

Works on macOS and Windows.
Usage:  macOS    python3 claude_scan_check.py
        Windows  py claude_scan_check.py
Options: [--out FOLDER] [--home FOLDER] [--app FOLDER]

Every scan saves a text log in "scan-records" next to this script (or in --out).
If anything Umber Finch is found, including a mere mention in Claude's logs, it
also saves a zip of the evidence there, with a SHA-256 checksum for every file.

Claude's own files are only ever read, never changed. No network, no other
programs started. Standard library only.

Exit codes: 0 = no trace, 1 = traces found, 2 = could not tell, 3 = saving failed.

What it looks for (reported by independent researchers, December 2026):
  umber-finch.json     the check was switched on and about to contact the server
  umber-finch-2.json   the server had sent the key that unlocks the module
  umber-finch-3.json   the server accepted a report
  "[umber-finch] ..."  log lines; "worker forked" means the module was started
  umber-finch.bin      the encrypted module itself (shipped, not necessarily run)
"""
import argparse
import datetime as dt
import getpass
import gzip
import hashlib
import json
import mmap
import os
import platform
import plistlib
import re
import sys
import zipfile
from pathlib import Path

RECORDS = {
    "umber-finch.json": (1, "check switched on, about to contact the server"),
    "umber-finch-2.json": (2, "server had sent the unlock key"),
    "umber-finch-3.json": (3, "server accepted a report"),
}
LEVELS = {
    1: "IT STARTED. The check was switched on, but nothing shows the module was unlocked.",
    2: "IT WAS ACTIVATED. The module was unlocked or started. Whether a report was\n"
       "  accepted is not shown.",
    3: "IT RAN, and the server accepted a report from this computer.",
}
FIRST_AFFECTED_DAY = "2026-12-15"
STAMP = r"^(20\d\d-\d\d-\d\d \d\d:\d\d:\d\d) \[\w+\]\s+"
LINE_TIME = re.compile(r"^20\d\d-\d\d-\d\d \d\d:\d\d:\d\d")
START = re.compile(STAMP + r"Starting app \{")
APP_VERSION = re.compile(r"^\s+appVersion: '([\d.]+)'")
UPGRADE = re.compile(STAMP + r"\[updater\] Version changed since last launch: ([\d.]+) \S+ ([\d.]+)")
# Anchored right after the timestamp, so a folder or chat merely *named*
# umber-finch does not count as evidence.
UMBER = re.compile(STAMP + r"\[umber-finch[\w-]*\]\s*(.{0,80})")
# Any other mention. It triggers saving but is not proof that anything ran.
# This project's own folder name (umber-finch-check) is ignored.
MENTION = re.compile(r"umber[-_ ]?finch(?![-_ ]check)", re.IGNORECASE)
HELPER = re.compile(STAMP + r"\[(?!umber-finch)[\w-]+\] worker forked")


def is_affected(version):
    parts = version.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return False
    series, patch = ".".join(parts[:2]), int(parts[2])
    if series in ("19.28495", "19.56994"):
        return True
    return ((series == "19.39161" and patch <= 7) or (series == "20.3155" and patch <= 1)
            or version == "20.5529.0")  # the last one is only reported for Windows


def when(seconds):
    return dt.datetime.fromtimestamp(seconds).strftime("%Y-%m-%d %H:%M:%S")


def open_text(path):
    opener = gzip.open if path.suffix == ".gz" else open
    return opener(path, "rt", encoding="utf-8", errors="replace")


def app_details(app):
    """Return (version, resources folder, extra files) for a macOS or Windows copy of the app."""
    if (app / "Contents").is_dir():
        info = app / "Contents/Info.plist"
        with open(info, "rb") as f:
            return plistlib.load(f).get("CFBundleShortVersionString", "?"), app / "Contents/Resources", [info]
    # Windows keeps the version in a folder name: app-1.2.3 or Claude_1.2.3.0_x64__...
    found = re.findall(r"(?:app-|Claude_)(\d+\.\d+\.\d+)", str(app))
    return found[-1] if found else "unknown version", app / "resources", []


def file_contains(path, needle):
    with open(path, "rb") as f:
        if path.stat().st_size == 0:
            return False
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            return m.find(needle) != -1


class Report:
    def __init__(self, home):
        self.home, self.level, self.gaps = str(home), 0, []
        self.lines, self.reasons, self.files = [], [], []

    def say(self, text=""):
        text = text.replace(self.home, "~")
        self.lines.append(text)
        print(text)

    def save(self, reason, *paths):
        """Note a reason to build the evidence zip, and any extra files for it."""
        self.reasons.append(reason.replace(self.home, "~"))
        self.files.extend(paths)

    def evidence(self, level, text):
        self.level = max(self.level, level)
        self.say(f"  FOUND  {text}")

    def gap(self, text):
        self.gaps.append(text)
        self.say(f"  ?      {text}")


def check_apps(rep, apps):
    rep.say("APP COPIES (installed, or waiting as an update)")
    if not apps:
        rep.say("  none found")
    for app in apps:
        try:
            version, resources, extra = app_details(app)
            modules = [p for p in resources.rglob("umber-finch*") if p.is_file()]
            in_asar = file_contains(resources / "app.asar", b"umber-finch")
        except (OSError, ValueError, plistlib.InvalidFileException) as e:
            rep.say(f"  could not read {app}: {e}")
            continue
        present = bool(modules or in_asar)
        if present:
            rep.save(f"{app} contains the module", *extra, resources / "app.asar", *modules)
        state = "CONTAINS the module" if present else "does not contain the module"
        rep.say(f"  {version} {state}: {app}")


def holds_no_data(names):
    """Windows only: a folder of profile folders, or just the note left when the data moved."""
    if any(n == "fcache" or n.lower().startswith("umber-finch") for n in names):
        return False
    return (any(re.match(r"(anthropicpbc\.)?claude_", n, re.IGNORECASE) for n in names)
            or all(n.startswith(".user-data-left") for n in names))


def check_records(rep, folders):
    rep.say("\nSAVED RECORDS")
    read_any = False
    for folder in folders:
        try:
            names = {p.name for p in folder.iterdir()}
        except OSError as e:
            rep.gap(f"could not read {folder}: {e.strerror}")
            continue
        if holds_no_data(names):  # also true for an empty folder
            continue
        read_any = True
        hits = sorted(n for n in names if n.lower().startswith("umber-finch"))
        if not hits:
            rep.say(f"  none in {folder}")
        for name in hits:
            path = folder / name
            rep.save(f"record file {name}", path)
            level, meaning = RECORDS.get(name, (1, "unrecognised Umber Finch file"))
            try:
                changed = when(path.stat().st_mtime)
                if name in RECORDS:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError("unexpected format")
                    if not set(data) - {"__internal__"}:
                        rep.say(f"  {name} exists but is empty (changed {changed})")
                        continue
            except (OSError, ValueError):
                rep.gap(f"{name} exists but could not be read")
                continue
            # Contents are never printed: they can hold keys and an account hash.
            rep.evidence(level, f"{name}, changed {changed}: {meaning}")
    if not read_any:
        rep.gap("no Claude Desktop data folder could be read")


def read_logs(rep, folders):
    """Return (launches, umber lines, versions in upgrade lines, first log time, mentions)."""
    launches, umber, upgrades, first, mentions = [], [], set(), None, {}
    parsed = []
    paths = [p for folder in folders for p in sorted(folder.rglob("*.log*")) if p.is_file()]
    for path in paths:
        is_main = re.match(r"main\d*\.", path.name) is not None
        begin, events = None, []
        try:
            with open_text(path) as f:
                for line in f:
                    if m := UMBER.match(line):
                        umber.append((m[1], m[2].strip()))
                    elif MENTION.search(line):
                        mentions[path.name] = mentions.get(path.name, 0) + 1
                    if not is_main:
                        continue
                    if t := LINE_TIME.match(line):
                        begin = begin or t[0]
                        # A start line opens the next run; it must not extend the last one.
                        if not START.match(line):
                            events.append(("time", t[0]))
                    if m := START.match(line):
                        events.append(("start", m[1]))
                    elif m := APP_VERSION.match(line):
                        events.append(("version", m[1]))
                    elif m := HELPER.match(line):
                        events.append(("helper", m[1]))
                    elif m := UPGRADE.match(line):
                        upgrades.update((m[2], m[3]))
        except (OSError, EOFError) as e:
            rep.gap(f"could not fully read log {path.name}: {e}")
        if begin:
            parsed.append((begin, path.name, events))
    # Logs rotate (main.log -> main1.log -> ...), so replay them oldest first.
    for begin, _, events in sorted(parsed, key=lambda p: p[:2]):
        first = first or begin
        for kind, value in events:
            if kind == "start":
                launches.append({"start": value, "end": value, "version": None, "helpers": 0})
            elif launches:
                run = launches[-1]
                if kind == "time":
                    run["end"] = value
                elif kind == "version":
                    run["version"] = run["version"] or value
                else:
                    run["helpers"] += 1
    # Windows can keep a copy of the same logs in two folders, so count each launch once.
    unique = {}
    for run in launches:
        kept = unique.setdefault(run["start"], run)
        kept["version"] = kept["version"] or run["version"]
        kept["end"] = max(kept["end"], run["end"])
        kept["helpers"] = max(kept["helpers"], run["helpers"])
    return list(unique.values()), sorted(set(umber)), upgrades, first, mentions


def check_logs(rep, folders):
    rep.say("\nLOGS")
    launches, umber, upgrades, first, mentions = read_logs(rep, folders)
    if first is None:
        rep.gap("no usable main.log in " + (", ".join(map(str, folders)) or "any Claude logs folder"))
    else:
        rep.say(f"  go back to {first}; {len(launches)} app launches recorded")
        if first[:10] > FIRST_AFFECTED_DAY:
            rep.gap(f"logs start after {FIRST_AFFECTED_DAY}, when the module first shipped")
    for time, text in umber[:20]:
        rep.evidence(2 if "worker forked" in text else 1, f"log line {time}  [umber-finch] {text}")
    if umber:
        rep.save(f"{len(umber)} [umber-finch] log line(s)")
    else:
        rep.say("  no [umber-finch] lines")
    for name, count in sorted(mentions.items()):
        rep.say(f"  {name} mentions Umber Finch on {count} other line(s) (not proof that it ran)")
        rep.save(f"{name} mentions Umber Finch")

    affected = [r for r in launches if r["version"] and is_affected(r["version"])]
    rep.say(f"\nTIMES AN AFFECTED VERSION WAS RUNNING: {len(affected)}")
    for r in affected:
        rep.say(f"  {r['version']}  {r['start']} to {r['end']}, "
                f"{r['helpers']} other helper start(s) logged")
        if not r["helpers"]:
            rep.gap("no helper starts logged in that run, so silence proves little")
    for v in sorted(upgrades - {r["version"] for r in affected}):
        if is_affected(v):
            rep.gap(f"{v} was installed, but its launches are missing from the logs")
    return affected


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc(seconds):
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).isoformat(timespec="seconds")


def scan_header(started):
    mac = platform.mac_ver()[0]
    system = f"macOS {mac}" if mac else f"{platform.system()} {platform.version()}"
    return ["CLAUDE DESKTOP UMBER FINCH SCAN",
            f"  scanned:  {started.isoformat(timespec='seconds')}",
            f"  computer: {platform.node()} ({system}, {platform.machine()})",
            f"  account:  {getpass.getuser()}",
            f"  scanner:  {Path(__file__).name}, SHA-256 {sha256(__file__)}", ""]


def create_private(path):
    """Create a new file. Never overwrites. On macOS only this account can read it;
    Windows ignores the 0600 and applies the containing folder's permissions."""
    flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "w+b")


def build_zip(target, rep, header, folders, logs, updates):
    """Copy the evidence into a zip. Returns the files that could not be copied."""
    files = list(rep.files)
    for folder in folders:
        # Not the whole folder: it also holds cookies, sign-in data and conversations.
        files += [folder / "fcache", folder / "ant-did"]
    for folder in logs:
        files += [p for p in sorted(folder.rglob("*")) if p.is_file()]
    files += updates
    manifest, failed = [], []
    with create_private(target) as raw, zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
        for path in dict.fromkeys([*files, Path(__file__).resolve()]):
            if not path.exists() and path.name in ("fcache", "ant-did"):
                continue
            if path.is_symlink():
                # A link could pull an unrelated private file into the zip.
                failed.append(f"{path}: is a link to {os.readlink(path)}, not followed")
                continue
            try:
                info = path.stat()
                digest, size = hashlib.sha256(), 0
                # C:\Users\... becomes files/C/Users/..., so the zip opens on any system.
                name = "/".join(["files", *re.findall(r"\w+", path.drive), *path.parts[1:]])
                entry = zipfile.ZipInfo(name, dt.datetime.fromtimestamp(info.st_mtime).timetuple()[:6])
                entry.compress_type = zipfile.ZIP_DEFLATED
                entry.external_attr = 0o600 << 16
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
                with os.fdopen(fd, "rb") as src, z.open(entry, "w", force_zip64=True) as dst:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        digest.update(chunk)  # hash exactly the bytes that are stored
                        dst.write(chunk)
                        size += len(chunk)
            except OSError as e:
                failed.append(f"{path}: {e.strerror}")
                continue
            manifest.append({"file": name, "original_path": str(path), "bytes": size,
                             "sha256": digest.hexdigest(), "modified_utc": utc(info.st_mtime),
                             "created_utc": utc(getattr(info, "st_birthtime", info.st_ctime))})
        listing = {}
        for folder in folders:
            try:
                listing[str(folder)] = [
                    {"name": p.name, "bytes": p.lstat().st_size, "modified_utc": utc(p.lstat().st_mtime)}
                    for p in sorted(folder.iterdir())]
            except OSError as e:
                failed.append(f"listing of {folder}: {e.strerror}")
        z.writestr("report.txt", "\n".join(header + rep.lines) + "\n")
        z.writestr("manifest.json", json.dumps(
            {"reasons_saved": rep.reasons, "files": manifest, "could_not_copy": failed,
             "claude_data_folder_listing": listing}, indent=2))
    with zipfile.ZipFile(target) as z:
        bad = z.testzip()
        if bad:
            raise OSError(f"zip failed its self-check at {bad}")
    return failed


def save_results(rep, out, started, *places):
    out.mkdir(parents=True, exist_ok=True)
    computer = re.sub(r"[^A-Za-z0-9-]+", "-", platform.node().split(".")[0]) or "computer"
    stem = f"claude-scan_{computer}_{started.strftime('%Y%m%d-%H%M%S')}"
    header = scan_header(started)
    problem = None
    rep.say("\nSAVED FOR YOUR RECORDS")
    if rep.reasons:
        target = out / f"{stem}_EVIDENCE.zip"
        try:
            failed = build_zip(target, rep, header, *places)
            rep.say(f"  evidence: {target}")
            rep.say(f"  zip SHA-256: {sha256(target)}")
            rep.say("  why: " + "; ".join(rep.reasons))
            rep.say("  Private: it holds Claude's logs, and may hold keys and an account hash.")
            for item in failed:
                rep.say(f"  could not copy {item}")
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            problem = e
            rep.say(f"  EVIDENCE ZIP FAILED: {e}")
    else:
        rep.say("  no evidence zip, because nothing was found")
    log = out / f"{stem}.txt"
    rep.say(f"  log: {log}")
    with create_private(log) as f:
        f.write(("\n".join(header + rep.lines) + "\n").encode("utf-8"))
    if problem:
        raise problem


def existing(paths):
    found = []
    for p in paths:
        try:
            if p.exists():
                found.append(p)
        except OSError:  # no permission to look
            pass
    return list(dict.fromkeys(found))


def mac_places(home):
    """Return (app copies, data folders, log folders, updater files)."""
    library = home / "Library"
    apps = [Path("/Applications/Claude.app"), home / "Applications/Claude.app"]
    for cache in library.glob("Caches/com.anthropic.claudefordesktop*"):
        apps += cache.glob("**/Claude.app")
    return (apps, [p for p in library.glob("Application Support/Claude*") if p.is_dir()],
            [library / "Logs/Claude"],
            [p for p in library.glob("Caches/com.anthropic.claudefordesktop.ShipIt/**/ShipIt*") if p.is_file()])


def windows_places(local, roaming):
    """The same for Windows, where the data folder has moved between versions and
    Microsoft Store style installs keep their own copy under Packages."""
    packages = list(local.glob("Packages/*Claude_*/LocalCache"))
    data = [roaming / "Claude", *(p / "Roaming/Claude" for p in packages)]
    logs = []
    for base in [local, *(p / "Local" for p in packages)]:
        data += [base / "Claude-Data", *base.glob("Claude-Data/*[Cc]laude_*")]
        logs.append(base / "Claude/logs")
    logs += [d / "logs" for d in data]
    squirrel = local / "AnthropicClaude"
    return ([p for p in squirrel.glob("app-*") if p.is_dir()], [d for d in existing(data) if d.is_dir()],
            [d for d in existing(logs) if d.is_dir()], list(squirrel.glob("*.log")))


def store_apps():
    """Windows Store style installs. The registry lists them without needing admin rights."""
    import winreg
    apps = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Classes\Local Settings\Software\Microsoft"
                            r"\Windows\CurrentVersion\AppModel\Repository\Packages") as packages:
            for i in range(winreg.QueryInfoKey(packages)[0]):
                name = winreg.EnumKey(packages, i)
                if re.match(r"(AnthropicPBC\.)?Claude_", name, re.IGNORECASE):
                    try:
                        with winreg.OpenKey(packages, name) as package:
                            apps.append(Path(winreg.QueryValueEx(package, "PackageRootFolder")[0]) / "app")
                    except OSError:
                        continue
    except OSError:
        pass
    return apps


def find_places(home):
    """home is None for the current account. Another folder may be a copy from either system."""
    if home is None:
        home = Path.home().resolve()
        if os.name != "nt":
            return home, mac_places(home)
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData/Local").resolve()
        roaming = Path(os.environ.get("APPDATA") or home / "AppData/Roaming").resolve()
        apps, *rest = windows_places(local, roaming)
        return home, (apps + store_apps(), *rest)
    home = home.resolve()
    if (home / "AppData").is_dir():
        return home, windows_places(home / "AppData/Local", home / "AppData/Roaming")
    return home, mac_places(home)


def main():
    ap = argparse.ArgumentParser(description="Check whether Umber Finch ran on this computer.")
    ap.add_argument("--home", type=Path, help="home folder to check (default: yours)")
    ap.add_argument("--app", type=Path, action="append",
                    help="app to check: Claude.app, or on Windows the folder that contains 'resources'")
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parent / "scan-records",
                    help="where to save the log and any evidence zip")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # older Windows consoles can't show every character
    started = dt.datetime.now().astimezone()
    home, (apps, folders, logs, updates) = find_places(args.home)
    rep = Report(home)

    check_apps(rep, existing(args.app or apps))
    check_records(rep, folders)
    affected = check_logs(rep, logs)
    code = verdict(rep, affected)
    try:
        save_results(rep, args.out.resolve(), started, folders, logs, updates)
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        print(f"\nSAVING FAILED, do not rely on the saved files: {e}", file=sys.stderr)
        return 3
    return code


def verdict(rep, affected):
    rep.say("\nRESULT")
    if rep.level:
        rep.say("  " + LEVELS[rep.level])
        return 1
    if rep.gaps:
        rep.say("  NO TRACE FOUND, but the evidence has gaps (marked ? above), so this is not a clear no.")
        return 2
    if affected:
        rep.say("  NO TRACE FOUND. An affected version did run here, but its logs show other helpers\n"
                "  starting and not this one, so the module very probably never ran.")
    else:
        rep.say("  NO TRACE FOUND, and the logs show no affected version ever running here.")
    rep.say("  This relies on the app's own records, which can be deleted or incomplete.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
