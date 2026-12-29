"""Tests using made-up files. Run: python3 -m unittest"""
import hashlib
import json
import plistlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("claude_scan_check.py")
SECRET = "do-not-print-me"


def launch(version, day="2026-12-26", helper=True):
    text = f"{day} 10:00:00 [info] Starting app {{\n  appVersion: '{version}',\n}}\n"
    return text + (f"{day} 10:00:05 [info] [git] worker forked\n" if helper else "")


OLD = launch("19.9903.1", "2026-12-01")


class ScanTest(unittest.TestCase):
    def scan(self, code, *expected, records=None, logs=None, module=False, data=True, zipped=None, links=None):
        """Scan a made-up home folder, then check the exit code, output and saved files."""
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out:
            home = Path(tmp).resolve()
            folder = home / "Library/Application Support/Claude"
            log_dir = home / "Library/Logs/Claude"
            res = home / "Claude.app/Contents/Resources"
            for d in (folder, log_dir, res):
                d.mkdir(parents=True)
            if data:
                (folder / "config.json").write_text("{}")
            for name, content in (records or {}).items():
                (folder / name).write_text(content if isinstance(content, str) else json.dumps(content))
            for name, content in ({"main.log": OLD} if logs is None else logs).items():
                (log_dir / name).write_text(content)
            for name, content in (links or {}).items():
                (home / name).write_text(content)
                (log_dir / name).symlink_to(home / name)
            (res / "app.asar").write_bytes(b"x umber-finch x" if module else b"x")
            (res.parent / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "1.2.3"}))

            before = sorted((str(p), p.stat().st_mtime_ns) for p in home.rglob("*"))
            r = subprocess.run([sys.executable, "-I", SCRIPT, "--home", home,
                                "--app", home / "Claude.app", "--out", out],
                               capture_output=True, text=True)
            after = sorted((str(p), p.stat().st_mtime_ns) for p in home.rglob("*"))

            logs_saved, zips = list(Path(out).glob("*.txt")), list(Path(out).glob("*.zip"))
            self.assertEqual(len(logs_saved), 1, r.stderr)
            saved = logs_saved[0].read_text()
            self.assertIn(r.stdout.strip(), saved)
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


if __name__ == "__main__":
    unittest.main()
