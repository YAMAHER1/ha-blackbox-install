"""Synthetic cases only. These tests never contact Home Assistant."""

import json
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

import yaml

from blackbox.archive import assemble
from blackbox.diagnostic_metrics import ANALYSIS, BOUNDS, ErrorCounts, IncidentLog, fair_rows, group_id
from blackbox.insights import History
from blackbox.main import Store, save
from blackbox.overview import build
from blackbox.panel import Job
from blackbox.preferences import Preferences, validate


class MetricTests(unittest.TestCase):
    def test_device_turns(self):
        rows = [dict(device_id="a", seq=i) for i in range(600)]
        rows += [dict(device_id="b", seq=600), dict(device_id="c", seq=601)]
        picked = fair_rows(rows, 32)
        self.assertEqual([x["device_id"] for x in picked[:4]], ["a", "b", "c", "a"])
        self.assertEqual(len(picked), 32)

    def test_late_device_survives_history_cap(self):
        h = History()
        for seq in range(10001):
            h.down("sensor.noisy", seq, seq + 1)
            h.open.pop("sensor.noisy").update(outcome="recovered", end=seq + 0.1)
        h.down("sensor.quiet", 10002, 10003)
        self.assertIn("sensor.quiet", h.latest_overflow)
        self.assertEqual(h.episode_counts["sensor.noisy"], 10001)

    def test_group_scope_and_zero_threshold(self):
        rec = dict(config_entry_id="broker", platform="mqtt")
        self.assertNotEqual(
            group_id("a", dict(rec, device_id="1")), group_id("b", dict(rec, device_id="2"))
        )
        for width, expected in [(0, 2), (1, 1)]:
            obj = IncidentLog(width, 10)
            obj.begin("cloud", "a", 0, 1)
            obj.begin("cloud", "b", 0, 2)
            obj.close("a", 4, 3)
            obj.close("b", 7, 4)
            total = next(obj.grouped())[3]
            self.assertEqual(
                (total["episodes"], total["duration_s"], total["transitions"]), (expected, 7, 2)
            )

    def test_clipped_intervals_do_not_cross_gap(self):
        obj = IncidentLog(10, 10)
        obj.begin("a", "x", 5, None, True)
        obj.stop(8)
        obj.begin("a", "x", 100, 8)
        obj.stop(104, "at_end")
        total = next(obj.grouped())[3]
        self.assertEqual(total["duration_s"], 7)
        for k in ("open_at_end", "initial_episodes", "transitions", "interrupted"):
            self.assertEqual(total[k], 1)
        self.assertEqual(total["episodes"], 2)

    def test_counter_snapshots_window_reset_ambiguous_names(self):
        q = ErrorCounts(5)
        row = dict(name="test", first_occurred=1, count=2)
        q.add(4, [row])
        q.add(5, [dict(row, count=8)])
        self.assertIsNone(q.summary()["adjacent"])
        q.add(6, [dict(row, count=10)])
        q.add(7, [row])
        q.add(8, [dict(row, count=5)])
        self.assertEqual((q.growth, q.resets, q.summary()["first_last"]), (5, 1, 0))
        q.add(9, [row, row])
        self.assertIsNone(q.summary()["first_last"])
        self.assertEqual(q.summary()["duplicate_keys"], 1)

    def test_settings_validate_and_commit_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SimpleNamespace(path=Path(tmp) / "db", options=dict(comparison_limit=100))
            changes = []
            rec = SimpleNamespace(emit=lambda *args: changes.append(args))
            prefs = Preferences(store)
            initial = prefs.revision
            for key, (_, lo, hi) in BOUNDS.items():
                for v in (False, lo - 1, hi + 1, 1.5, "1"):
                    with self.assertRaises(ValueError):
                        validate(key, v)
            with self.assertRaises(ValueError):
                prefs.save(rec, initial, "analysis", json.dumps(dict(ANALYSIS, example_limit=0)))
            self.assertEqual(initial, prefs.revision)
            self.assertFalse(prefs.path.exists())
            config = dict(ANALYSIS, comparison_limit=37, show_observations=True)
            prefs.save(rec, initial, "analysis", json.dumps(config))
            self.assertEqual(changes[0][1]["comparison_limit"], 37)
            with self.assertRaises(RuntimeError):
                prefs.save(rec, initial, "analysis", "ha")
            copy = Preferences(SimpleNamespace(path=store.path, options={}))
            self.assertEqual(copy.public()["values"]["comparison_limit"], 37)
            prefs.save(rec, prefs.revision, "analysis", "ha")
            self.assertEqual(store.options["comparison_limit"], 100)

    def test_supervisor_defaults(self):
        root = Path(__file__).resolve().parents[1] / "blackbox"
        cfg = yaml.safe_load((root / "config.yaml").read_text(encoding="utf-8"))
        tr = yaml.safe_load((root / "translations/ru.yaml").read_text(encoding="utf-8"))
        for k, v in ANALYSIS.items():
            self.assertEqual(cfg["options"][k], v)
            self.assertIn(k, tr["configuration"])
            if k in BOUNDS:
                _, lo, hi = BOUNDS[k]
                self.assertEqual(cfg["schema"][k], f"int({lo},{hi})?")


class ReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(
            self.root / "events.db",
            512,
            0,
            options=dict(disk_guard=False, comparison_limit=32, example_limit=2),
        )
        db = self.store.db
        self.addCleanup(db.close)
        self.t = int(time.time()) - 1300
        self.end = self.t + 560
        self.ids = ["sensor.noise", "sensor.other", "sensor.unique"]
        data = dict(
            core={},
            integrations=[dict(domain="cloud"), dict(domain="mqtt")],
            devices=[dict(id="noisy"), dict(id="quiet")],
            entities=[
                dict(
                    entity_id=x,
                    platform="cloud" if i < 2 else "mqtt",
                    config_entry_id="PRIVATE_ID",
                    device_id="noisy" if i < 2 else "quiet",
                )
                for i, x in enumerate(self.ids)
            ],
            states=[
                dict(entity_id=x, state="unavailable" if i < 2 else "off", attributes={})
                for i, x in enumerate(self.ids)
            ],
        )

        def event(at, kind, **body):
            db.execute(
                "INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)",
                (self.t + at, "boot", kind, json.dumps(dict(format=4, **body))),
            )

        def transition(at, uid, old, new):
            event(
                at,
                "state_changed",
                data=dict(entity_id=uid, old_state=dict(state=old), new_state=dict(state=new)),
            )

        def log(dt, n):
            r = [
                dict(
                    name="PRIVATE_LOG",
                    first_occurred=self.t - 100,
                    timestamp=self.t + dt,
                    count=n,
                    message=["PRIVATE_MESSAGE"],
                )
            ]
            save(db, self.t + dt, ({"errors": json.dumps(r).encode()}, {}, {}))

        with db:
            save(db, self.t - 10, ({k: json.dumps(v).encode() for k, v in data.items()}, {}, {}))
            log(-3, 1)
            log(3, 3)
            log(551, 6)
            for i in range(55):
                for j, uid in enumerate(self.ids[:2]):
                    transition(i * 10 + 2 + j * 0.1, uid, "unavailable", "on")
                for j, uid in enumerate(self.ids[:2]):
                    transition(i * 10 + 5 + j * 0.1, uid, "on", "unavailable")
            transition(548, self.ids[2], "off", "unavailable")
            event(549, "trace_batch", records=[], state="ok")
            event(550, "heartbeat")

    def test_rare_and_repeated_channels(self):
        view = build(self.store, self.t, self.end)
        groups = {g["key"]: g for g in view["groups"]}
        cloud = groups["cloud"]["events"][0]
        self.assertEqual((groups["cloud"]["count"], cloud["episodes"], cloud["transitions"]), (1, 56, 110))
        self.assertEqual(len(cloud["examples"]), 2)
        self.assertEqual(cloud["first_at"], self.t)
        self.assertEqual(cloud["open_at_end"], 1)
        self.assertEqual(groups["mqtt"]["events"][0]["objects"], 1)
        target = self.root / "audit.zip"
        assemble(target, self.store, None, None, Job("audit", [self.t, self.end], ""))
        with zipfile.ZipFile(target) as z:
            audit = json.loads(z.read("audit/activity.json"))
            ov = json.loads(z.read("audit/overview.json"))
            sample = audit["diagnosis"]["details"]
            stats = sample["selection"]
            self.assertEqual((stats["shown"], stats["eligible"], stats["represented"]), (32, 113, 2))
            self.assertIn("sensor.unique", [r["entity_id"] for r in sample["episodes"][:2]])
            large = max(audit["period"]["summary"]["outages"], key=lambda x: x["transitions"])
            self.assertEqual(large["duration_s"], cloud["duration_s"])
            self.assertEqual(ov["error_counts"]["including_baseline"], 5)
            self.assertEqual(ov["error_counts"]["adjacent"], 3)
            self.assertEqual(ov["error_counts"]["first_last"], 3)
            self.assertEqual(ov["state_counts"]["snapshot_bad"], 2)
            self.assertEqual(ov["state_counts"]["unavailable"], 3)
            self.assertFalse(ov["trace_coverage"]["warning"])

    def test_private_export_and_tail(self):
        self.store.options.update(trace_tail_s=5)
        target = self.root / "report.zip"
        assemble(target, self.store, None, None, Job("report", [self.t, self.end], ""))
        with zipfile.ZipFile(target) as z:
            body = b"".join(z.read(k) for k in z.namelist())
            for key in ["PRIVATE_", "noisy", "quiet", *self.ids]:
                self.assertNotIn(key.encode(), body)
            report = json.loads(z.read("summary.json"))
            self.assertTrue(report["trace_coverage"]["warning"])
            self.assertEqual(report["trace_coverage"]["tail_s"], 11)
            self.assertEqual(report["error_counts"]["adjacent"], 3)

    def test_repeat_and_view_limits(self):
        self.store.options.update(repeat_command_s=3, timeline_limit=8)
        with self.store.db as db:
            for t in (551, 556):
                for k in range(10):
                    data = dict(
                        domain="switch", service="turn_on", service_data=dict(entity_id=f"switch.d{k}")
                    )
                    db.execute(
                        "INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)",
                        (self.t + t, "boot", "call_service", json.dumps(dict(data=data))),
                    )
        view = build(self.store, self.t, self.end)
        self.assertFalse(any(g["key"] == "automation" for g in view["groups"]))
        self.store.options.update(repeat_command_s=8)
        view = build(self.store, self.t, self.end)
        group = next(g for g in view["groups"] if g["key"] == "automation")
        self.assertEqual((group["count"], len(group["events"])), (10, 8))
