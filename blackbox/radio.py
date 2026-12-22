"""Opt-in ZHA measurements. Never persist full HA diagnostics or router credentials."""
import asyncio
import json
import math
import os
import re
import time
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout

COUNTERS = {
    "ok": "APS_DATA_TX_UNICAST_SUCCESS",
    "failed": "APS_DATA_TX_UNICAST_FAILED",
    "retry": "APS_DATA_TX_UNICAST_RETRY",
    "discoveries": "ROUTE_DISCOVERY_INITIATED",
    "cca": "PHY_CCA_FAIL_COUNT",
}
PERIODS = (0, 15, 30, 60, 120)
WIDTHS = ("unknown", "20", "40", "40+", "40-")
MAX_BYTES = 16 * 1024 * 1024
BASE = "http://supervisor/core/api/diagnostics/config_entry/"
STATES = ("ok", "partial", "offline", "busy", "no_zha", "denied", "unavailable",
          "timeout", "too_large", "invalid", "wifi", "settings")


def valid_number(x, low, high):
    return type(x) in (float, int) and low <= x <= high and math.isfinite(x)


def integer(x, lo, hi):
    if type(x) is int:
        return x if lo <= x <= hi else None
    if isinstance(x, str) and re.fullmatch(r"[0-9]{1,16}", x.strip()):
        return integer(int(x), lo, hi)
    return None


def channel_overlap(zigbee, wifi, width):
    """Nominal frequency bands, not an attribution test for interference."""
    if integer(zigbee, 11, 26) is None or integer(wifi, 1, 13) is None:
        return "unknown"
    diff = (2405 + 5 * (int(zigbee) - 11)) - (2407 + 5 * int(wifi))
    if abs(diff) <= 11:
        return "primary"
    if abs(diff) > 31 or width == "20":
        return "outside"
    side = "40+" if diff > 0 else "40-"
    possible = (diff > 0 and int(wifi) <= 9) or (diff < 0 and int(wifi) >= 5)
    if not possible:
        return "outside"
    if width in ("unknown", "40"):
        return "possible"
    return "secondary" if width == side else "outside"


def counter(v):
    """Return a raw value and reset number. Do not evaluate repr from zigpy."""
    if isinstance(v, dict) and "repr" in v:
        v = v["repr"]
    if isinstance(v, str) and len(v) <= 512 and v.startswith("Counter("):
        v = dict(re.findall(r"\b(_raw_value|reset_count)=([0-9]{1,16})\b", v))
    if isinstance(v, dict):
        val = v.get("_raw_value", v.get("value"))
        epoch = integer(v.get("reset_count", 0), 0, 2**48)
    else:
        val, epoch = v, 0
    val = integer(val, 0, 2**48)
    return None if val is None or epoch is None else (val, epoch)


def clean_sample(raw):
    """Allowlist for every export, including the filtered GitHub format."""
    raw = raw if isinstance(raw, dict) else {}
    state = raw.get("state")
    out = {"state": state if state in STATES else "invalid"}
    for k, lo, hi in (("channel", 11, 26), ("wifi_channel", 1, 13),
                      ("interval_minutes", 0, 120), ("elapsed_ms", 0, 120000)):
        v = integer(raw.get(k), lo, hi)
        if v is not None:
            out[k] = v
    for k in ("at", "since", "wifi_at"):
        if valid_number(raw.get(k), 1, 1e11):
            out[k] = raw[k]
    if raw.get("wifi_width") in WIDTHS:
        out["wifi_width"] = raw["wifi_width"]
    if raw.get("wifi_source") in ("manual", "sensor"):
        out["wifi_source"] = raw["wifi_source"]
    out["overlap"] = channel_overlap(out.get("channel"), out.get("wifi_channel"),
                                     out.get("wifi_width", "unknown"))
    energy = raw.get("energy") or {}
    if isinstance(energy, dict):
        out["energy"] = {str(k): round(v, 2) for k, v in energy.items()
                         if str(k) in {str(n) for n in range(11, 27)}
                         and valid_number(v, 0, 100)}
    for group in ("counters", "delta"):
        values = raw.get(group)
        if isinstance(values, dict):
            out[group] = {k: values[k] for k in COUNTERS if type(values.get(k)) is int
                          and 0 <= values[k] <= 2**48}
    if out.get("delta") and "since" in out:
        d = out["delta"]
        total = d.get("ok", 0) + d.get("failed", 0)
        if total and "ok" in d and "failed" in d:
            out["failure_pct"] = round(100 * d["failed"] / total, 2)
    if raw.get("boundary") in ("initial", "reset", "changed", "gap", "partial"):
        out["boundary"] = raw["boundary"]
    return out


def measure(response, now, wifi, previous=None):
    """Reduce HA /diagnostics/config_entry/<id> to numerical ZHA facts only."""
    data = response["data"]
    if not isinstance(data, dict):
        raise ValueError()
    app = data.get("application_state") or {}
    channel = integer((app.get("network_info") or {}).get("channel"), 11, 26)
    group = (app.get("counters") or {}).get("ezsp_counters") or {}
    parsed = {k: counter(group.get(name)) for k, name in COUNTERS.items()}
    counters = {k: pair[0] for k, pair in parsed.items() if pair is not None}
    epochs = {k: pair[1] for k, pair in parsed.items() if pair is not None}
    out = clean_sample(dict(state="ok", at=now, energy=data.get("energy_scan"),
                            channel=channel, counters=counters, **wifi))
    if len(out.get("energy", {})) != 16 or len(counters) != len(COUNTERS) or not channel:
        out["state"] = "partial" if counters or out.get("energy") else "unavailable"
    baseline = (now, channel, wifi.copy(), counters, epochs)
    if not previous:
        out["boundary"] = "initial"
    else:
        ts, old_ch, old_wifi, old, resets = previous
        if not (0 < now - ts <= 3 * 3600):
            out["boundary"] = "gap"
        elif not channel or channel != old_ch or wifi != old_wifi:
            out["boundary"] = "changed"
        elif not counters or counters.keys() != old.keys():
            out["boundary"] = "partial"
        elif resets != epochs or any(counters[k] < old[k] for k in counters):
            out["boundary"] = "reset"
        else:
            out["since"] = ts
            out["delta"] = {k: counters[k] - old[k] for k in counters}
    return clean_sample(out), baseline


async def fetch(session, token, entry):
    if not isinstance(entry, str) or not re.fullmatch(r"[A-Za-z0-9]{20,64}", entry):
        return "no_zha", None
    async with session.get(BASE + entry, headers={"Authorization": "Bearer " + token},
                           allow_redirects=False, timeout=ClientTimeout(total=35)) as res:
        if res.status in (401, 403):
            return "denied", None
        if res.status != 200:
            return "unavailable", None
        buf = bytearray()
        async for part in res.content.iter_chunked(65536):
            if len(buf) + len(part) > MAX_BYTES:
                return "too_large", None
            buf.extend(part)
        return "ok", await asyncio.to_thread(json.loads, buf)


class Radio:
    """One bounded sampler per recorder. No radio probes by default."""
    def __init__(self, rec):
        self.rec = rec
        self.path = Path(rec.store.path).with_name("radio.json")
        self.interval = 0
        self.wifi = {}
        self.sensor = rec.store.options.get("wifi_channel_entity", "")
        if not isinstance(self.sensor, str) or not re.fullmatch(r"sensor[.][a-z0-9_]+", self.sensor):
            self.sensor = ""
        self.detected = None
        self.entry = None
        self.source = "checking"
        self.previous = None
        self.last = None
        self.busy = False
        self.next_attempt = 0
        self.due = None
        self.wake = asyncio.Event()
        self.pending = False
        self.paused = lambda: False
        try:
            cfg = json.loads(self.path.read_bytes())
            self._apply(cfg["interval"], cfg["channel"], cfg["width"], cfg["at"])
        except (OSError, KeyError, TypeError, ValueError):
            pass

    def _apply(self, interval, channel, width, at):
        if (type(interval) is not int or interval not in PERIODS or width not in WIDTHS
                or integer(channel, 0, 13) is None or not valid_number(at, 1, 1e11)
                or (int(channel) and width == "40+" and int(channel) > 9)
                or (int(channel) and width == "40-" and int(channel) < 5)):
            raise ValueError()
        self.interval = interval
        self.wifi = (dict(wifi_width=width, wifi_at=at, wifi_source="sensor") if self.sensor
                     else dict(wifi_channel=int(channel), wifi_width=width, wifi_at=at,
                               wifi_source="manual") if int(channel) else {})
        self.due = time.monotonic() + 60 * interval if interval else None

    def set_sensor(self,uid):
        # Keep the existing sampling schedule and manual fallback. Never start a scan.
        self.sensor=uid
        self.detected=None
        self.previous=None
        self.last=None
        previous_due=self.due
        try:
            cfg=json.loads(self.path.read_bytes())
            self._apply(self.interval,cfg["channel"],cfg["width"],cfg["at"])
        except (OSError,ValueError,TypeError,KeyError):
            self.wifi={}
        self.due=previous_due

    def configure(self, interval, channel, width):
        if self.busy or self.pending:
            raise RuntimeError()
        at = time.time()
        previous = self.interval, self.wifi, self.due
        self._apply(interval, channel, width, at)
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(interval=interval, channel=channel,
                                           width=width, at=at)), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            self.interval, self.wifi, self.due = previous
            raise
        self.previous = None
        self.last = None
        self.rec.emit("zha_radio", clean_sample(dict(state="settings", at=at,
                                                       interval_minutes=interval, **self.context())))
        self.wake.set()

    def integrations(self, rows, *, checking=False):
        """Only one loaded ZHA entry can supply energy measurements."""
        entry = None
        source = "checking" if checking else "unknown"
        if isinstance(rows, list) and all(isinstance(item, dict) for item in rows):
            entries = [item for item in rows if item.get("domain") == "zha"]
            loaded = [item.get("entry_id") for item in entries if item.get("state") == "loaded"]
            if not loaded:
                source = "inactive" if entries else "absent"
            elif len(loaded) > 1:
                source = "multiple"
            elif isinstance(loaded[0], str) and re.fullmatch(r"[A-Za-z0-9]{20,64}", loaded[0]):
                entry, source = loaded[0], "ready"
        if self.entry != entry:
            self.previous = self.last = None
            self.pending = False
        self.entry, self.source = entry, source

    def status(self):
        return dict(interval=self.interval, wifi=self.wifi, ready=bool(self.entry),
                    source=self.source,
                    sensor=bool(self.sensor), detected=self.detected,
                    busy=self.busy or self.pending, sample=self.last,
                    wait=max(0, math.ceil(self.next_attempt - time.monotonic())))

    def sensor_report(self, row):
        if not self.sensor or row.get("entity_id") != self.sensor:
            return
        current = integer(row.get("state"), 1, 13)
        if self.detected == current:
            return
        self.detected = current
        self.previous = None
        self.rec.emit("zha_radio", clean_sample(dict(state="wifi", at=time.time(),
                                                     **self.context())))

    def context(self):
        if not self.sensor:
            return self.wifi.copy()
        return dict(wifi_source="sensor", wifi_channel=self.detected,
                    wifi_width=self.wifi.get("wifi_width", "unknown"))

    def request(self):
        if (not self.entry or self.busy or self.pending or self.paused()
                or time.monotonic() < self.next_attempt or not self.rec.online
                or self.rec.failed or self.rec.q.qsize() >= self.rec.q.maxsize // 10):
            return False
        self.pending = True
        self.wake.set()
        return True

    async def once(self, session, token):
        if self.busy:
            return
        self.busy = True
        self.pending = False
        self.next_attempt = time.monotonic() + 60
        start = time.monotonic()
        result = dict(state="invalid")
        entry = self.entry
        context = self.context()
        try:
            if not self.rec.online or self.rec.failed:
                result["state"] = "offline"
            elif self.paused() or self.rec.q.qsize() >= self.rec.q.maxsize // 10:
                result["state"] = "busy"
            else:
                status, payload = await fetch(session, token, entry)
                result["state"] = status
                if status == "ok" and entry == self.entry and self.rec.online:
                    result, baseline = await asyncio.to_thread(
                        measure, payload, time.time(), context, self.previous)
                    if context == self.context() and entry == self.entry and self.rec.online:
                        self.previous = baseline
                    else:
                        result = dict(state="partial",boundary="changed")
                        self.previous = None
                elif status == "ok":
                    result["state"] = "offline"
        except TimeoutError:
            result = dict(state="timeout")
        except Exception:
            # Never render an exception, request header or raw HA metadata.
            result = dict(state="invalid")
        finally:
            self.busy = False
        if entry != self.entry:
            return
        if result["state"] not in ("ok", "partial"):
            self.previous = None
        result.update(at=result.get("at", time.time()), interval_minutes=self.interval,
                      elapsed_ms=int((time.monotonic() - start) * 1000))
        self.last = clean_sample(result)
        if not self.rec.emit("zha_radio", self.last):
            self.previous = None

    async def run(self, token):
        async with ClientSession() as session:
            while not self.rec.stop:
                self.wake.clear()
                if not self.pending:
                    timeout = None if self.due is None else max(0, self.due - time.monotonic())
                    try:
                        await asyncio.wait_for(self.wake.wait(), timeout=timeout)
                        continue
                    except TimeoutError:
                        pass
                if self.entry and time.monotonic() >= self.next_attempt:
                    await self.once(session, token)
                self.due = time.monotonic() + self.interval * 60 if self.interval else None
