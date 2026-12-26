"""Shared analysis settings, definitions and counters. No I/O or device commands."""

from collections import defaultdict, deque

# Default, minimum and maximum. User choices cannot lift hard recorder limits.
BOUNDS = {
    "incident_window_s": (1, 0, 10),
    "comparison_limit": (500, 32, 2000),
    "timeline_limit": (32, 8, 80),
    "example_limit": (5, 1, 12),
    "repeat_command_s": (30, 1, 120),
    "trace_tail_s": (45, 5, 300),
}
ANALYSIS = {key: v[0] for key, v in BOUNDS.items()}
ANALYSIS["show_observations"] = False


def settings(options):
    result = ANALYSIS.copy()
    for key, default in ANALYSIS.items():
        value = (options or {}).get(key)
        if type(value) is not type(default):
            continue
        if key in BOUNDS:
            _, lo, hi = BOUNDS[key]
            if not lo <= value <= hi:
                continue
        result[key] = value
    return result


def group_id(uid, rec):
    """Radio platforms use the individual device, never an entire broker."""
    device = rec.get("device_id")
    entry = rec.get("config_entry_id")
    if isinstance(device, str) and device and rec.get("platform") in ("mqtt", "zha"):
        return ("device", device)
    if entry and isinstance(entry, str):
        return ("integration", entry)
    if device and isinstance(device, str):
        return ("device", device)
    return ("entity", uid)


def fair_rows(rows, limit):
    """Give every device one turn, then every remaining device a second, etc."""
    buckets = defaultdict(deque)
    for row in rows:
        buckets[row["device_id"]].append(row)
    turns = deque(buckets.values())
    result = []
    while turns and len(result) < limit:
        bucket = turns.popleft()
        result.append(bucket.popleft())
        if bucket:
            turns.append(bucket)
    return result


class ErrorCounts:
    """Compare counters without retaining message texts or returning logger names."""

    def __init__(self, start):
        self.start = start
        self.previous = {}
        self.first = None
        self.last = None
        self.snapshots = self.growth = self.resets = self.matched = 0
        self.edge = self.shared = self.ambiguous = 0

    def add(self, at, data):
        if not isinstance(data, list) or at < self.start:
            return
        current = {}
        for r in data:
            if not isinstance(r, dict) or type(r.get("count")) is not int:
                continue
            name, first = r.get("name"), r.get("first_occurred")
            if not isinstance(name, str) or type(first) not in (int, float):
                continue
            key = name, first
            if key in current:
                self.ambiguous += 1
                current[key] = None
            else:
                current[key] = r["count"]
        for key, n in current.items():
            previous = self.previous.get(key)
            if previous is not None and n is not None:
                self.growth += max(0, n - previous)
                self.resets += int(n < previous)
                self.matched += 1
        if self.first is None:
            self.first = dict(current)
            self.first_at = at
        self.edge = self.shared = 0
        if self.snapshots:
            for key, n in current.items():
                base = self.first.get(key)
                if base is not None and n is not None:
                    self.edge += max(0, n - base)
                    self.shared += 1
        self.previous = current
        self.snapshots += 1
        self.last = at

    def summary(self):
        return dict(
            first_at=getattr(self, "first_at", None),
            last_at=self.last,
            snapshots=self.snapshots,
            adjacent=self.growth if self.matched else None,
            first_last=self.edge if self.shared else None,
            comparable_pairs=self.matched,
            shared_groups=self.shared,
            resets=self.resets,
            duplicate_keys=self.ambiguous,
        )


GLOSSARY = {
    "error_counts": "Ключ группы журнала состоит из имени источника и времени первого сообщения. "
    "adjacent суммирует положительные изменения счётчиков между соседними сохранёнными снимками внутри окна. "
    "first_last сравнивает только первый и последний снимки в окне. Сбросы и неоднозначные ключи пропускаются. "
    "null означает недостаток сопоставимых данных. Один сбой может давать много сообщений.",
    "outages": "transitions считает переходы сущностей в unavailable. episodes объединяет близкие начала одного источника "
    "в пределах incident_window_s от начала эпизода. Ноль разделяет даже одновременные переходы. "
    "open_at_end считает незавершённые эпизоды на границе окна, interrupted обозначает разрыв, "
    "unknown_end — потерю известного состояния хотя бы одного канала. Признаки могут пересекаться. "
    "Начальная недоступность учитывается отдельно от новых переходов. duration_s считает объединение интервалов "
    "без повторного учёта одновременного простоя. Разрывы записи прерывают измерение.",
    "trace_coverage": "last_read_at — последняя попытка чтения трасс. tail_s — время от неё до конца окна. "
    "Ошибки шагов проверяются и для failed_conditions. Отсутствие общей ошибки запуска не исключает ошибку шага.",
}


class IncidentLog:
    """One outage per channel until its next state. No recovery inferred across a gap."""

    def __init__(self, window, limit):
        self.window, self.limit = window, limit
        self.open = {}
        self.last = {}
        self.entries = []
        self.omitted = 0

    def begin(self, key, uid, at, seq, initial=False):
        if uid in self.open:
            return
        row = self.last.get(key)
        if (
            row is None
            or not row["active"]
            or row["initial"] != initial
            or not self.window
            or not 0 <= at - row["at"] <= self.window
            or uid in row["members"]
        ):
            if len(self.entries) >= self.limit:
                self.omitted += 1
                return
            row = dict(
                key=key,
                at=at,
                initial=initial,
                members=set(),
                first_uid=uid,
                end=at,
                seq=seq,
                transitions=0,
                active=0,
            )
            self.last[key] = row
            self.entries.append(row)
        row["members"].add(uid)
        row["active"] += 1
        row["transitions"] += int(not initial)
        self.open[uid] = row
        return row

    def close(self, uid, at, seq=None, reason="unknown"):
        row = self.open.pop(uid, None)
        if row:
            row["active"] -= 1
            row["end"] = max(row["end"], at)
            if seq is None:
                row["open_end"] = True
                row[reason] = True
        return row

    def stop(self, at, reason="gap"):
        for uid in list(self.open):
            self.close(uid, at, reason=reason)
        self.last.clear()

    def grouped(self):
        groups = defaultdict(list)
        for row in self.entries:
            groups[row["key"]].append(row)
        for key, entries in groups.items():
            right = duration = 0
            members = set()
            for row in sorted(entries, key=lambda x: x["at"]):
                members.update(row["members"])
                duration += max(0, row["end"] - max(row["at"], right))
                right = max(right, row["end"])
            yield (
                key,
                entries,
                members,
                dict(
                    objects=len(members),
                    episodes=len(entries),
                    duration_s=round(duration, 3),
                    transitions=sum(row["transitions"] for row in entries),
                    unavailable_on_snapshot=any(r["initial"] for r in entries),
                    initial_episodes=sum(r["initial"] for r in entries),
                    first_at=entries[0]["at"],
                    last_at=entries[-1]["at"],
                    open_at_end=sum(bool(r.get("at_end")) for r in entries),
                    interrupted=sum(bool(r.get("gap")) for r in entries),
                    unknown_end=sum(bool(r.get("unknown")) for r in entries),
                    unconfirmed_ends=sum(bool(r.get("open_end")) for r in entries),
                ),
            )
