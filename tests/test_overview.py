"""Checks for owner-only diagnostics and compatibility entry points."""

from pathlib import Path
import json
import tempfile
import time
import unittest
from unittest.mock import patch

from aiohttp.test_utils import TestClient, TestServer

from blackbox.main import Store, Recorder, save
from blackbox.overview import build
from blackbox.panel import panel


class Sample:
    def fixture(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "events.db", 512, 0, options={"disk_guard": False})
        self.db = self.store.db
        self.addCleanup(self.db.close)
        self.end = int(time.time()) - 10
        self.start = self.end - 600

    def snapshot(self, keys, extra=None, at=None):
        data = dict(
            core={"components": list(keys)},
            devices=[],
            integrations=[dict(domain=k, state="loaded") for k in keys],
            entities=[dict(platform=k, entity_id="sensor." + k, device_id=k) for k in keys],
            states=[
                dict(entity_id="sensor." + k, state="on", attributes={"friendly_name": "Owner's label " + k})
                for k in keys
            ],
        )
        data.update(extra or {})
        with self.db:
            save(
                self.db, at or self.start + 1, ({k: json.dumps(v).encode() for k, v in data.items()}, {}, {})
            )

    def event(self, dt, kind, **body):
        self.db.execute(
            "INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)",
            (self.start + dt, "demo", kind, json.dumps(body)),
        )

    def state(self, dt, k, old, new, **attrs):
        self.event(
            dt,
            "state_changed",
            data={
                "entity_id": "sensor." + k,
                "old_state": {"state": old},
                "new_state": {"state": new, "attributes": attrs},
            },
        )

    def report(self, start=None):
        self.db.commit()
        self.view = build(self.store, start or self.start, self.end)
        return {r["key"]: r for r in self.view["groups"]}


class OwnerTests(Sample, unittest.TestCase):
    def setUp(self):
        self.fixture()

    def test_dynamic_registry_without_zigbee(self):
        keys = ["esphome", "mqtt", "modbus", "matter", "thread", "bluetooth", "user_platform"]
        self.snapshot(keys)
        self.state(8, "user_platform", "on", "unavailable")
        self.state(10, "user_platform", "unavailable", "off")
        self.state(12, "matter", "1", "unknown")
        m = self.report()
        self.assertEqual(set(m), set(keys))
        self.assertTrue(m["user_platform"]["basic"])
        self.assertEqual(m["user_platform"]["events"][0]["until"], self.start + 10)
        self.assertEqual(m["matter"]["unavailable"], 0)
        self.assertEqual(m["matter"]["unknown"], 1)
        self.assertFalse(self.view["graphs"])
        self.assertNotIn("zigbee2mqtt", m)

    def test_gaps_cut_durations_and_repeat_sequences(self):
        self.snapshot(["mqtt"])
        self.state(1, "mqtt", "on", "unavailable")

        def command(t):
            self.event(
                t, "call_service", data=dict(service="turn_on", service_data={"entity_id": "switch.test"})
            )

        command(2)
        self.event(3, "loss", count=4)
        self.state(5, "mqtt", "unavailable", "on")
        command(6)
        command(18)
        m = self.report()
        self.assertEqual(m["automation"]["count"], 1)
        self.assertNotIn("until", m["mqtt"]["events"][0])
        self.assertEqual(self.view["stats"]["gaps"], 1)
        self.assertNotIn("automation", self.report(self.start + 7))

    def test_only_real_signal_samples_and_no_future(self):
        self.snapshot(
            ["esphome", "zha"],
            {"zigbee": [dict(device_reg_id="door", lqi=110, rssi=-55, neighbors=[1], routes=[])]},
        )
        self.state(5, "esphome", "-66", "-67", unit_of_measurement="dBm")
        self.state(105, "esphome", "-67", "-78", unit_of_measurement="dBm")
        self.state(110, "esphome", "-78", "nan", unit_of_measurement="dBm")
        self.state(605, "esphome", "-78", "-80", unit_of_measurement="dBm")
        self.event(120, "zha_radio", energy={"12": 35, "18": 72}, channel=18)
        m = self.report()
        self.assertEqual(m["zha"]["info"]["energy"]["18"], 72)
        self.assertEqual(m["zha"]["info"]["neighbors"], 1)
        self.assertEqual(len(self.view["graphs"]), 3)
        self.assertEqual([p[1] for p in self.view["graphs"][0]["points"]], [-67, -78])
        self.report(self.start + 200)
        self.assertEqual(self.view["graphs"], [])

    def test_timing_and_provenance(self):
        self.snapshot(["mqtt", "modbus", "matter"])
        self.event(
            10,
            "system_log_event",
            data={"name": "homeassistant.components.modbus", "message": ["timeout SECRET_LOG"]},
        )
        self.event(
            11, "system_log_event", data={"name": "custom_components.other", "message": "modbus timeout"}
        )
        self.event(15, "z2m_bridge", kind_="health", retained=True, mqtt={"connected": False})
        self.event(16, "integration_status", domain="matter", state="setup_retry")
        m = self.report()
        self.assertEqual(m["modbus"]["count"], 1)
        self.assertEqual(m["matter"]["count"], 1)
        self.assertNotIn("SECRET_LOG", json.dumps(self.view))
        self.assertNotIn("broker", m["mqtt"]["info"])
        self.event(20, "z2m_bridge", retained=False, mqtt={"connected": False})
        self.assertFalse(self.report()["mqtt"]["info"]["broker"])

    def test_trace_error_not_false_and_no_duplicates(self):
        self.snapshot(["automation"])
        a = dict(
            run="abc", rule="def", domain="automation", start=self.start + 1, outcome="failed_conditions"
        )
        b = dict(a, run="xyz", steps=[dict(path="condition/0", error=True)])
        self.event(5, "trace_batch", records=[a, b, b])
        m = self.report()
        self.assertEqual(m["automation"]["count"], 1)
        self.assertIn("condition/0", m["automation"]["events"][0]["detail"])

    def test_disabled_missing_unavailable(self):
        self.snapshot(
            ["custom"],
            dict(
                integrations=[
                    dict(domain="custom", state="setup_error"),
                    dict(domain="unused", disabled_by="user"),
                ],
                entities=[],
                states=[],
            ),
        )
        groups = self.report()
        self.assertTrue(groups["custom"]["issue"])
        self.assertEqual(groups["custom"]["measured"], 0)
        self.assertNotIn("unused", groups)
        self.assertFalse(self.report(self.start + 400)["custom"]["measured"])

    def test_limits_and_read_only(self):
        self.snapshot(["mqtt"])
        for t in range(10):
            self.event(9, "heartbeat")
        with patch("blackbox.overview.MAX_EVENTS", 3):
            self.report()
            self.assertEqual(self.view["stats"]["events"], 3)
            self.assertTrue(any("Большой журнал" in n for n in self.view["notes"]))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 10)
        for t in (self.end, self.end + 1, self.end - 259201, float("nan")):
            with self.assertRaises(ValueError):
                build(self.store, t, self.end)


class WebTests(Sample, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.fixture()
        self.snapshot(["esphome"])
        self.rec = Recorder(self.store)
        self.client = TestClient(TestServer(panel(self.rec, peer="127.0.0.1")))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)

    async def test_access_and_owner_data(self):
        client = self.client
        main = await (await client.get("/")).text()
        self.assertNotIn("Owner's label", main)
        self.assertNotIn("@TOKEN@", main)
        for q in ["", "?start=nan&end=2", "?start=10&end=5", "?start=2&end=300000"]:
            self.assertEqual((await client.get("/overview" + q)).status, 400)
        url = f"/overview?start={self.start}&end={self.end}"
        response = await client.get(url)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual((await response.json())["groups"][0]["key"], "esphome")
        self.assertNotIn("esphome", await (await client.get("/status?view=compact")).text())
        self.assertEqual((await client.post("/action", data={"action": "mark"})).status, 403)
        self.assertEqual((await client.get("/credential")).status, 403)
        self.rec.stop = True
        self.assertEqual((await client.get(url)).status, 503)

    async def test_older_tools_are_reachable(self):
        advanced = await (await self.client.get("/?view=advanced")).text()
        for key in (
            "hourAudit",
            "goalAudit",
            "rf",
            "net",
            "netRequest",
            "mark",
            "limit",
            "addPair",
            "goalStart",
            "saveFocus",
            "compareFile",
            "focusMqtt",
            "addFeedback",
            "clear",
            "diagnostics",
        ):
            self.assertIn('id="' + key + '"', advanced)
        self.assertNotIn("@TOKEN@", advanced)
        self.assertNotIn('id="github"', advanced)
        self.assertNotIn('id="send"', advanced)
        self.assertEqual((await self.client.get("/radio/map.js")).status, 200)
        self.assertEqual((await self.client.get("/marks")).status, 200)
