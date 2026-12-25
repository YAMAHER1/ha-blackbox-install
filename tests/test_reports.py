"""Run from the repository root with python -m unittest discover -s tests."""
import hashlib
import json
from pathlib import Path
import re
import tempfile
import time
import unittest
import zipfile

import yaml

from blackbox.archive import assemble
from blackbox.main import Store, save
from blackbox.panel import Cancelled, Job

APP = Path(__file__).resolve().parents[1] / "blackbox"
VERSION = yaml.safe_load((APP / "config.yaml").read_text(encoding="utf-8"))["version"]


class ReleaseTests(unittest.TestCase):
    def test_release_notes_for_previous_installation(self):
        notes = (APP / "CHANGELOG.md").read_text(encoding="utf-8")
        headings = re.findall(r"^## (\d+\.\d+\.\d+)$", notes, re.MULTILINE)
        self.assertEqual(len(headings), len(set(headings)))
        self.assertEqual(headings[0], VERSION)
        latest, installed = map(re.escape, headings[:2])
        result = re.compile(rf"^#* {latest}\n(?:^(?!#* {installed}).*\n)*", re.MULTILINE).search(notes)
        self.assertIsNotNone(result)
        for label in ("Выбрать период", "Выгрузить технический аудит", "Выгрузить обезличенные данные"):
            self.assertIn(label, result.group())
        self.assertNotIn("## " + headings[1], result.group())

    def test_build_context(self):
        commands = (APP / "Dockerfile").read_text(encoding="utf-8").splitlines()
        files = {f for cmd in commands if cmd.startswith("COPY ") for f in cmd.split()[1:-1]}
        for source in APP.glob("*.py"):
            self.assertIn(source.name, files)
        self.assertTrue(all((APP / f).is_file() for f in files))
        self.assertIn(VERSION, (APP / "ui.html").read_text(encoding="utf-8"))


class ReportTests(unittest.TestCase):
    uid = "switch.private_fixture"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.store = Store(self.root / "sample.db", 512, 0, options={"disk_guard": False})
        self.addCleanup(self.store.db.close)
        self.db = self.store.db
        self.end = int(time.time()) - 60
        self.start = self.end - 72 * 3600
        data = [dict(entity_id=self.uid, state="off", attributes={"friendly_name": "PRIVATE_LABEL"})]
        with self.db:
            save(self.db, self.start - 20, ({"states": json.dumps(data).encode()}, {}, {}))

    def event(self, seconds, event_type, **body):
        self.db.execute("INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)",
                        (self.start + seconds, "demo", event_type, json.dumps(dict(format=4, **body))))

    def command(self, t, verb):
        self.event(t, "call_service", data=dict(domain="switch", service=verb,
                                                  service_data=dict(entity_id=self.uid)))

    def export(self, mode, span=None):
        target = self.root / (mode + ".zip")
        job = Job(mode, span or [self.start, self.end], "")
        meta = assemble(target, self.store, None, None, job)
        with zipfile.ZipFile(target) as z:
            self.assertIsNone(z.testzip())
            if mode == "report":
                self.assertEqual(sorted(z.namelist()), ["START.md", "schema.json", "summary.json"])
                content = b"".join(z.read(key) for key in z.namelist())
                for value in (self.uid, "PRIVATE_LABEL", "PRIVATE_RULE", "PRIVATE_TEXT",
                              "192.0.2.7", "0x0000000000000001", "PRIVATE_RUN"):
                    self.assertNotIn(value.encode(), content)
                result = json.loads(z.read("summary.json"))
            else:
                index = json.loads(z.read("index.json"))
                self.assertEqual(index["version"], VERSION)
                self.assertEqual(index["schema"], 5)
                self.assertEqual(len(index["audit"]), 5)
                for part in index["audit"] + index["parts"]:
                    self.assertEqual(hashlib.sha256(z.read(part["file"])).hexdigest(), part["sha256"])
                period = json.loads(z.read("audit/activity.json"))["period"]
                self.assertIn(self.uid, period["names"].values())
                result = period["summary"]
            self.assertEqual(result["coverage"]["events"], meta["events"])
            self.assertEqual(result["version"], VERSION)
            return result

    def test_whole_window_and_privacy(self):
        with self.db:
            self.command(0, "turn_on")
            self.event(10, "system_log_event", data=dict(message="PRIVATE_TEXT 192.0.2.7"))
            self.event(15, "z2m_device", address="0x0000000000000001", retained=True, kind="reading")
            self.command(20, "turn_off")
            self.db.executemany("INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)",
                                ((t, "demo", "heartbeat", '{"format":4}') for t in
                                 range(self.start+60, self.end+1, 60)))
        shared = self.export("report")
        self.assertEqual([p.name for p in self.root.glob("*.zip")], ["report.zip"])
        self.assertEqual(shared["coverage"]["gaps"], 0)
        self.assertEqual(shared["coverage"]["span_s"], 72 * 3600)
        self.assertEqual(shared["loads"][0]["command_duration_s"], 20)
        self.assertEqual(shared["mqtt"]["retained_or_unverified"], 1)
        self.assertEqual(shared, self.export("audit"))

    def test_gap_breaks_a_cycle_and_prevents_false_duration(self):
        with self.db:
            self.command(2, "turn_on")
            self.event(100, "loss", count=3)
            self.command(105, "turn_off")
        result = self.export("report")
        self.assertTrue(result["coverage"]["missing_end"])
        self.assertEqual(result["coverage"]["lost"], 3)
        self.assertTrue(result["loads"][0]["interrupted"])
        self.assertNotIn("command_duration_s", result["loads"][0])

    def test_deduplicate_traces_and_distinguish_false_from_error(self):
        first = dict(rule="PRIVATE_RULE", domain="automation", run="PRIVATE_RUN",
                     start=self.start, outcome="running")
        with self.db:
            self.event(1, "trace_batch", records=[first])
            terminal = dict(first, outcome="failed_conditions")
            self.event(2, "trace_batch", records=[dict(terminal, steps=[
                {"path": "condition/0", "error": True}, {"path": "PRIVATE_TEXT", "error": True}])])
            self.event(3, "trace_batch", records=[terminal, first, dict(terminal, rule="other",
                       steps=[{"path": "condition/1", "pass": False}])])
        traces = self.export("report")["traces"]
        self.assertEqual(traces["unique"], 2)
        self.assertEqual(traces["failed_conditions"], {"error": 1, "false": 1})
        self.assertEqual(traces["errors"][0]["steps"], ["condition/0"])

    def test_empty_invalid_and_cancellation(self):
        with self.assertRaisesRegex(ValueError, "не содержит"):
            self.export("report")
        with self.assertRaisesRegex(ValueError, "72"):
            self.export("report", [self.start-1, self.end])
        with self.db:
            self.command(1, "turn_on")
        job = Job("report", [self.start, self.end], "")
        job.stop.set()
        with self.assertRaises(Cancelled):
            assemble(self.root/"stopped.zip", self.store, None, None, job)
        self.assertFalse((self.root/"stopped.zip").exists())


if __name__ == "__main__":
    unittest.main()
