"""Bounded analysis of simultaneous outage starts. No I/O or HA dependencies."""
from collections import defaultdict
from statistics import median

WINDOW = 0.25
MAX_STARTS = 10000
MAX_REGISTRY = 50000
BREAKS = {"startup", "shutdown", "connected", "disconnected", "loss"}


class Recurrence:
    def __init__(self):
        self.devices = {}
        self.starts = []
        self.segment = self.dropped = 0
        self.limited_registry = False

    def register(self, row):
        if not isinstance(row, dict):
            return
        uid, device = row.get("entity_id"), row.get("device_id")
        if not isinstance(uid, str) or not 0 < len(uid) <= 255:
            return
        if uid not in self.devices and len(self.devices) >= MAX_REGISTRY:
            self.limited_registry = True
            return
        if not isinstance(device, str) or not 0 < len(device) <= 255:
            device = None
        # A reassigned entity must not bridge two physical devices.
        if self.devices.setdefault(uid, device) != device:
            self.devices[uid] = None

    def gap(self):
        self.segment += 1

    def start(self, uid, seq, t):
        if len(self.starts) >= MAX_STARTS or len(uid) > 255:
            self.dropped += 1
            return
        self.starts.append((self.segment, uid, seq, t))

    def result(self):
        # Resolve at report time, including conflicting mappings in later volumes.
        groups = defaultdict(list)
        for segment, uid, seq, t in self.starts:
            device = self.devices.get(uid)
            stream = groups[segment, bool(device), device or uid]
            if not stream or t - stream[-1][0] > WINDOW or uid in stream[-1][2]:
                stream.append((t, seq, {}))
            stream[-1][2][uid] = t

        series = []
        for (_, linked, _), stream in groups.items():
            run = []
            for _, seq, members in stream:
                if run and run[-1][1].keys() != members.keys():
                    self._summarize(series, linked, run)
                    run = []
                run.append((seq, members))
            self._summarize(series, linked, run)
        series.sort(key=lambda s: (-s["starts"], s["first_seq"]))
        return dict(window_s=WINDOW, groups=sum(map(len, groups.values())),
                    known_starts=len(self.starts), skipped=self.dropped,
                    registry_limited=self.limited_registry, series=series[:50],
                    omitted_series=max(0, len(series)-50))

    @staticmethod
    def _summarize(series, linked, run):
        if len(run) < 4:
            return
        times = [median(m.values()) for _, m in run]
        steps = [b-a for a,b in zip(times,times[1:])]
        period = median(steps)
        if period <= 0:
            return
        mad = median(abs(step-period) for step in steps)
        # Freeze the estimate after four starts. No refitting to later events.
        initial = median(steps[:3])
        hits = sum(abs(t-times[3]-i*initial) <= 1
                   for i,t in enumerate(times[4:], 1))
        series.append(dict(scope="device" if linked else "entity",
                           example=min(run[0][1]), members=len(run[0][1]),
                           starts=len(run), first_seq=run[0][0], last_seq=run[-1][0],
                           median_s=round(period,4), mad_s=round(mad,4),
                           initial_period_s=round(initial,4), tested=len(times)-4,
                           within_1s=hits if initial > 2 else None))
