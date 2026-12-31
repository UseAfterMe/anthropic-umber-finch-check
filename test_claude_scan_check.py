"""Tests using made-up files. Run: python3 -m unittest"""
import hashlib
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import claude_scan_check

SCRIPT = Path(__file__).with_name("claude_scan_check.py")
SECRET = "do-not-print-me"


def launch(version, day="2026-12-26", helper=True):
    text = f"{day} 10:00:00 [info] Starting app {{\n  appVersion: '{version}',\n}}\n"
    return text + (f"{day} 10:00:05 [info] [git] worker forked\n" if helper else "")


OLD = launch("19.9903.1", "2026-12-01")


class ScanTest(unittest.TestCase):
    def scan(self, code, *expected, records=None, logs=None, module=False, data=True, zipped=None, links=None,
             data_at="Library/Application Support/Claude", logs_at="Library/Logs/Claude", app_at=None):
        """Scan a made-up home folder, then check the exit code, output and saved files."""
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out:
            home = Path(tmp).resolve()
            folder = home / data_at
            log_dir = home / logs_at
            app = home / (app_at or "Claude.app")
            res = app / ("resources" if app_at else "Contents/Resources")
            for d in (folder, log_dir, res):
                d.mkdir(parents=True)
            if data:
                (folder / "config.json").write_text("{}")
            for name, content in (records or {}).items():
                (folder / name).write_text(content if isinstance(content, str) else json.dumps(content))
            for name, content in ({"main.log": OLD} if logs is None else logs).items():
                (log_dir / name).write_text(content, encoding="utf-8")
            for name, content in (links or {}).items():
                (home / name).write_text(content)
                (log_dir / name).symlink_to(home / name)
            (res / "app.asar").write_bytes(b"x umber-finch x" if module else b"x")
            if not app_at:
                (res.parent / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.2.3"}))

            before = sorted((str(p), p.stat().st_mtime_ns) for p in home.rglob("*"))
            r = subprocess.run([sys.executable, "-I", SCRIPT, "--home", home,
                                "--out", out, *([] if app_at else ["--app", app])],
                               capture_output=True, text=True)
            after = sorted((str(p), p.stat().st_mtime_ns) for p in home.rglob("*"))

            logs_saved, zips = list(Path(out).glob("*.txt")), list(Path(out).glob("*.zip"))
            self.assertEqual(len(logs_saved), 1, r.stderr)
            saved = logs_saved[0].read_text(encoding="utf-8")
            self.assertIn(r.stdout.strip(), saved)
            if os.name != "nt":  # Windows uses the folder's permissions instead
                self.assertTrue(all(p.stat().st_mode & 0o077 == 0 for p in logs_saved + zips))
            if zipped is not None:
                self.assertEqual(len(zips), int(zipped))
            self.bundle = {}
            if zips:
                self.assertIn(hashlib.sha256(zips[0].read_bytes()).hexdigest(), saved)
                with zipfile.ZipFile(zips[0]) as z:
                    self.bundle = {n: z.read(n) for n in z.namelist()}

        self.assertEqual(before, after, "the scan changed files")
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.returncode, code, r.stdout)
        for text in expected:
            self.assertIn(text, r.stdout)
        self.assertNotIn(SECRET, r.stdout)
        self.assertNotIn(str(home), r.stdout)

    def bundled(self, ending):
        return [v for n, v in self.bundle.items() if n.endswith(ending)]

    # Saved files

    def test_clean_scan_saves_only_a_log(self):
        self.scan(0, "no evidence zip", zipped=False)

    def test_evidence_zip(self):
        line = "2026-12-26 10:00:06 [info] [umber-finch] worker forked\n"
        self.scan(1, "IT RAN",
                  records={"umber-finch-3.json": {"a": SECRET}, "Cookies": "session", "fcache": "f"},
                  logs={"main.log": OLD + line, "mcp.log": "other"}, zipped=True)
        self.assertEqual(json.loads(self.bundled("umber-finch-3.json")[0]), {"a": SECRET})
        self.assertEqual(self.bundled("mcp.log"), [b"other"])
        self.assertTrue(self.bundled("fcache"))
        self.assertFalse(self.bundled("Cookies"), "sign-in data must stay out")
        self.assertIn(b"IT RAN", self.bundle["report.txt"])
        manifest = json.loads(self.bundle["manifest.json"])
        self.assertEqual(manifest["could_not_copy"], [])
        for f in manifest["files"]:
            self.assertEqual(hashlib.sha256(self.bundle[f["file"]]).hexdigest(), f["sha256"])

    @unittest.skipIf(os.name == "nt", "creating links on Windows needs extra rights")
    def test_links_are_not_followed(self):
        self.scan(1, "private.txt: is a link", records={"umber-finch.json": {"a": 1}},
                  links={"private.txt": "unrelated"}, zipped=True)
        self.assertFalse(self.bundled("private.txt"))
        self.assertIn("is a link", self.bundle["manifest.json"].decode())

    def test_mentions_are_saved_but_are_not_proof(self):
        say = "2026-12-26 10:00:06 [info] title: "
        self.scan(0, "not proof that it ran", logs={"main.log": OLD + say + "Umber Finch news\n"}, zipped=True)
        self.scan(0, logs={"main.log": OLD + say + "/x/umber-finch-check\n"}, zipped=False)

    def test_unreadable_or_empty_record_is_saved(self):
        self.scan(2, records={"umber-finch-2.json": "{nope"}, zipped=True)
        self.scan(0, records={"umber-finch.json": {}}, zipped=True)

    # Detection

    def test_each_record(self):
        self.scan(1, "IT STARTED", records={"umber-finch.json": {SECRET: 1}})
        self.scan(1, "IT WAS ACTIVATED", records={"umber-finch-2.json": {"id": SECRET}})
        self.scan(1, "IT RAN", records={"umber-finch-3.json": {"a": SECRET}, "umber-finch.json": {SECRET: 1}})

    def test_log_lines(self):
        line = "2026-12-26 10:00:06 [info] [umber-finch] "
        self.scan(1, "IT WAS ACTIVATED", logs={"main.log": OLD + launch("20.3155.1") + line + "worker forked\n"})
        self.scan(1, "IT STARTED", logs={"main.log": OLD + line + "not sent (TypeError)\n"})
        self.scan(1, "IT WAS ACTIVATED", logs={"main.log": OLD, "other.log": line + "worker forked\n"})

    def test_name_alone_is_not_evidence(self):
        text = "2026-12-29 09:00:00 [info] cwd=/x/umber-finch-check [umber-finch] worker forked\n"
        self.scan(0, "no [umber-finch] lines", logs={"main.log": OLD + text})

    def test_empty_record(self):
        self.scan(0, "exists but is empty", records={"umber-finch.json": {}})

    def test_module_in_app(self):
        self.scan(0, "1.2.3 CONTAINS the module", module=True, zipped=True)
        self.assertTrue(self.bundled("app.asar"))
        self.scan(0, "1.2.3 does not contain")

    # Launch history and verdicts

    def test_clean(self):
        self.scan(0, "no affected version ever running")

    def test_affected_but_quiet(self):
        self.scan(0, "RUNNING: 1", "very probably never ran", logs={"main.log": OLD + launch("20.3155.1")})

    def test_rotated_logs_are_replayed_in_order(self):
        self.scan(0, "RUNNING: 1", "go back to 2026-12-01",
                  logs={"main.log": launch("20.3155.1"), "main1.log": OLD})

    def test_run_ends_at_its_own_last_line(self):
        self.scan(0, "2026-12-26 10:00:00 to 2026-12-26 10:00:05",
                  logs={"main.log": OLD + launch("20.3155.1") + launch("20.3155.2", "2026-12-28")})

    def test_version_boundaries(self):
        for v, n in (("19.28495.1", 1), ("19.39161.7", 1), ("19.39161.8", 0), ("19.56994.1", 1),
                     ("20.3155.0", 1), ("20.3155.2", 0)):
            self.scan(0, f"RUNNING: {n}", logs={"main.log": OLD + launch(v)})

    def test_gaps_are_not_a_pass(self):
        self.scan(2, "silence proves little", logs={"main.log": OLD + launch("20.3155.1", helper=False)})
        self.scan(2, "logs start after", logs={"main.log": launch("20.3155.2", "2026-12-28")})
        self.scan(2, "no usable main.log", logs={})
        self.scan(2, "no Claude Desktop data folder", data=False)
        self.scan(2, "could not be read", records={"umber-finch-2.json": "{nope"})
        up = "2026-12-28 10:00:00 [info] [updater] Version changed since last launch: 20.3155.1 → 20.3155.2\n"
        self.scan(2, "launches are missing", logs={"main.log": OLD + up})

    # Windows

    WINDOWS = {"data_at": "AppData/Roaming/Claude", "logs_at": "AppData/Roaming/Claude/logs",
               "app_at": "AppData/Local/AnthropicClaude/app-20.3155.1"}

    def test_windows_scan(self):
        line = "2026-12-26 10:00:06 [info] [umber-finch] worker forked\n"
        self.scan(0, "20.3155.1 does not contain", "very probably never ran",
                  logs={"main.log": OLD + launch("20.3155.1")}, zipped=False, **self.WINDOWS)
        self.scan(1, "IT RAN", "20.3155.1 CONTAINS", records={"umber-finch-3.json": {"a": SECRET}, "Cookies": "x"},
                  logs={"main.log": OLD + line}, module=True, zipped=True, **self.WINDOWS)
        self.assertTrue(self.bundled("app.asar") and self.bundled("main.log"))
        self.assertFalse(self.bundled("Cookies"), "sign-in data must stay out")

    def test_windows_data_locations(self):
        store = "AppData/Local/Packages/Claude_x/LocalCache/"
        for data_at, logs_at in ((store + "Roaming/Claude", store + "Roaming/Claude/logs"),
                                 ("AppData/Local/Claude-Data", "AppData/Local/Claude/logs"),
                                 ("AppData/Local/Claude-Data/claude_x", "AppData/Local/Claude-Data/claude_x/logs"),
                                 (store + "Local/Claude-Data/Claude_x", store + "Local/Claude/logs")):
            where = {**self.WINDOWS, "data_at": data_at, "logs_at": logs_at}
            self.scan(0, "no affected version ever running", **where)
            self.scan(1, "IT STARTED", records={"umber-finch.json": {"a": 1}}, **where)

    def test_windows_leftover_folder_is_not_a_pass(self):
        self.scan(2, "no Claude Desktop data folder", data=False, records={".user-data-left.claude_x": ""},
                  **{**self.WINDOWS, "logs_at": "AppData/Local/Claude/logs"})

    def test_same_logs_in_two_folders_count_once(self):
        text = OLD + launch("20.3155.1")
        with tempfile.TemporaryDirectory() as tmp:
            folders = [Path(tmp, "a"), Path(tmp, "b")]
            for folder in folders:
                folder.mkdir()
                (folder / "main.log").write_text(text)
            launches = claude_scan_check.read_logs(claude_scan_check.Report(tmp), folders)[0]
        self.assertEqual([(r["version"], r["helpers"]) for r in launches], [("19.9903.1", 1), ("20.3155.1", 1)])

    def test_windows_store_apps(self):
        class Key(str):
            def __enter__(self): return self
            def __exit__(self, *_): pass
        names = ["Claude_20.3155.2.0_x64__abc", "Other_1.0.0.0_x64__abc"]
        reg = mock.Mock(HKEY_CURRENT_USER="HKCU")
        reg.OpenKey.side_effect = lambda _, name: Key(name)
        reg.QueryInfoKey.return_value = (len(names), 0, 0)
        reg.EnumKey.side_effect = lambda _, i: names[i]
        reg.QueryValueEx.side_effect = lambda key, _: (f"/WindowsApps/{key}", 1)
        with mock.patch.dict("sys.modules", winreg=reg):
            apps = claude_scan_check.store_apps()
            reg.OpenKey.side_effect = FileNotFoundError
            self.assertEqual(claude_scan_check.store_apps(), [])
        self.assertEqual(apps, [Path("/WindowsApps", names[0], "app")])
        self.assertEqual(claude_scan_check.app_details(apps[0])[0], "20.3155.2")


if __name__ == "__main__":
    unittest.main()
