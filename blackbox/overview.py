"""Read-only, bounded owner view over the existing recorder. Never part of REPORT.zip."""

import json
import math
import re
import time
import zlib
from collections import Counter, defaultdict, deque
from contextlib import closing

if __package__:
    from .diagnostic_metrics import settings, group_id, IncidentLog
else:
    from diagnostic_metrics import settings, group_id, IncidentLog

if __package__:
    from .archive import decode, read, initial
    from .ha_traces import path as step_path, stamp, ref
    from .telemetry import obj, rows
else:
    from archive import decode, read, initial
    from ha_traces import path as step_path, stamp, ref
    from telemetry import obj, rows


MAX_EVENTS = 180000
DOMAINS = re.compile(r"[a-z0-9_]{1,96}")
NAMES = dict(
    zha="Zigbee · ZHA",
    zigbee2mqtt="Zigbee2MQTT",
    esphome="ESPHome",
    modbus="Modbus",
    mqtt="MQTT",
    thread="Thread",
    matter="Matter",
    bluetooth="Bluetooth",
    frigate="Frigate",
    shelly="Shelly",
    tuya="Tuya",
    automation="Автоматизации",
    script="Сценарии",
    systemmonitor="System Monitor",
    _recording="Запись BlackBox",
)
GUIDE = {
    "esphome": "Сравните питание, время работы узла и показания Wi-Fi. Снижение сигнала само по себе не доказывает причину отключения.",
    "matter": "Проверьте доступность устройства в Matter Server. Для устройств Thread проверьте также пограничный маршрутизатор.",
    "thread": "Сверьте состояние интеграции и доступность пограничного маршрутизатора. Полная карта Thread недоступна.",
    "mqtt": "Сверьте время с журналом брокера и состоянием издателя. Пауза одной сущности не означает сбой всего брокера.",
    "modbus": "Проверьте интервалы опроса и ответы соседних устройств на той же линии. Сырых кадров и счётчиков CRC в HA может не быть.",
    "zha": "Сравните питание, соседей и историю сигнала одного устройства. Снимок сети не доказывает путь конкретного пакета.",
    "zigbee2mqtt": "Сопоставьте доступность моста и устройств. Сохранённое брокером сообщение может быть старым.",
    "bluetooth": "Проверьте дальность приёма и доступность ближайшего адаптера или прокси.",
    "automation": "Откройте трассу запуска в HA. Сравните условия и входы перед указанным шагом.",
    "script": "Сверьте шаги сценария с трассой в Home Assistant.",
    "_recording": "Проверьте перезапуски, соединение с HA и свободное место. Через разрыв записи длительность не вычисляется.",
}
DEFAULT = "Сверьте время изменения с журналом HA, питанием устройства и другими сущностями этой интеграции."
BAD = ("unavailable", "unknown")
BREAK = {"loss", "disconnected", "startup", "shutdown", "history_cleared"}


def clean(v):
    return v.strip()[:120] if isinstance(v, str) else ""


def domain(v):
    return v if isinstance(v, str) and DOMAINS.fullmatch(v) else ""


def numeric(v):
    if type(v) not in (str, float, int):
        return None
    try:
        n = float(v)
        return n if math.isfinite(n) else None
    except (ValueError, OverflowError):
        return None


def snapshot(db, src, end):
    row = db.execute(
        "SELECT observed,payload FROM versions WHERE source=? AND observed<=? ORDER BY id DESC LIMIT 1",
        (src, end),
    ).fetchone()
    return (row[0], decode(row[1])) if row else (None, None)


class View:
    def __init__(self, start, end, options=None):
        self.params = settings(options)
        self.incidents = IncidentLog(self.params["incident_window_s"], 12000)
        self.sources, self.device_labels, self.cards = {}, {}, {}
        self.last_trace = None
        self.snapshot_counts = None
        self.start, self.end = start, end
        self.groups, self.reg, self.labels, self.values = {}, {}, {}, {}
        self.charts = defaultdict(dict)
        self.pending, self.commands, self.traces = {}, {}, set()
        self.trace_names = {}
        self.seen = set()
        self.notes = set()
        self.stats = Counter()
        self.observed = {}
        self.missing = []
        self.anchor = 0
        self.seq = self.boot = self.last = self.first = None
        self.segment = 0
        self.breaks = []
        self.bridge = {}

    def group(self, key):
        if key not in self.groups:
            self.groups[key] = dict(
                key=key,
                title=NAMES.get(key, key.replace("_", " ").capitalize()),
                entities=0,
                measured=0,
                unavailable=0,
                unknown=0,
                devices=set(),
                entries=Counter(),
                affected=[],
                count=0,
                events=[],
                guide=GUIDE.get(key, DEFAULT),
                basic=key not in GUIDE,
                info={},
            )
        return self.groups[key]

    def finding(self, key, at, title, detail="", uid="", advice="", source=None, seq=None):
        if not self.start <= at <= self.end:
            return
        group = self.group(key)
        ident = (key, title, source or uid)
        event = self.cards.get(ident)
        if event is None:
            if len(self.cards) >= 8192:
                self.notes.add("Достигнут предел групп замечаний. Уменьшите период.")
                return
            group["count"] += 1
            event = dict(
                at=at,
                first_at=at,
                title=title,
                name=self.labels.get(uid, uid),
                detail=detail,
                advice=advice or group["guide"],
                episodes=0,
                examples=deque(maxlen=self.params["example_limit"]),
            )
            self.cards[ident] = event
            group["events"].append(event)
        event["episodes"] += 1
        event["first_at"] = min(at, event["first_at"])
        example = dict(at=at, seq=seq if seq is not None else self.seq)
        if at >= event["at"]:
            event.update(example, detail=detail)
            event.pop("until", None)
        event["examples"].append(example)
        return event

    def seed(self, db, since):
        anchor = db.execute("SELECT payload FROM anchors WHERE boundary=?", (since,)).fetchone()
        states = decode(anchor[0]) if anchor else initial(db, since)[1]
        for uid, row in (states or {}).items():
            if uid in self.sources and obj(row).get("state") == "unavailable":
                self.incidents.begin(self.sources[uid], uid, since, None, True)

    def outage_cards(self):
        if self.last is None:
            return
        self.incidents.stop(
            self.last if self.end - self.last > 65 else self.end,
            "gap" if self.end - self.last > 65 else "at_end",
        )
        if self.incidents.omitted:
            self.notes.add("Достигнут предел эпизодов. Сузьте период для точных итогов.")
        for (domain, identity), records, members, summary in self.incidents.grouped():
            # Constant absences already appear in the affected device list.
            if not summary["transitions"]:
                continue
            last = records[-1]
            uid = last["first_uid"]
            event = self.finding(
                domain,
                last["at"],
                "Стало недоступно",
                "Общий интервал без двойного счёта. Совпадение по времени не устанавливает причину.",
                uid,
                source=identity,
                seq=last["seq"],
            )
            if event is None:
                continue
            event.update(summary)
            event["name"] = self.device_labels.get(uid) or (
                self.labels.get(uid) if len(members) == 1 else ""
            )
            event["examples"] = [
                dict(
                    at=r["at"],
                    seq=r["seq"],
                    until=None if r.get("open_end") else r["end"],
                    initial=r["initial"],
                )
                for r in records[-self.params["example_limit"] :]
            ]
            if not last.get("open_end"):
                event["until"] = last["end"]

    def signal(self, key, uid, name, unit, value, at):
        v = numeric(value)
        if v is None or not self.start <= at <= self.end:
            return
        if not (0 <= v <= 255 if unit == "LQI" else -150 <= v <= 0):
            return
        ident = (key, uid, name, unit)
        if len(self.charts) >= 192 and ident not in self.charts:
            self.notes.add("Показаны первые 192 канала сигнала.")
            return
        # Keep actual observations. Never synthesize samples over a gap.
        slot = min(95, int((at - self.start) * 96 / (self.end - self.start)))
        bucket = self.charts[ident]
        if slot not in bucket or at >= bucket[slot][0]:
            bucket[slot] = [at, round(v, 1), self.segment]

    def inventory(self, db):
        def get(src):
            t, data = snapshot(db, src, self.end)
            if t is not None:
                self.observed[src] = t
            return data

        for row in rows(get("integrations"), 20000):
            key = domain(row.get("domain"))
            if key and not row.get("disabled_by"):
                self.group(key)["entries"][clean(row.get("state")) or "unknown"] += 1
        # A registered platform can be present without a config entry, e.g. YAML.
        components = obj(get("core")).get("components")
        if isinstance(components, list):
            for key in NAMES:
                if key in components and key not in ("automation", "script", "zigbee2mqtt"):
                    self.group(key)
        names = {}
        for r in rows(get("devices"), 50000):
            did = clean(r.get("id"))
            if did:
                names[did] = clean(r.get("name_by_user")) or clean(r.get("name"))
        for r in rows(get("entities"), 100000):
            uid, key = clean(r.get("entity_id")), domain(r.get("platform"))
            if not uid or not key or r.get("disabled_by"):
                continue
            did = clean(r.get("device_id"))
            self.reg[uid] = key
            self.sources[uid] = key, group_id(uid, r)
            if did and names.get(did):
                self.device_labels[uid] = names[did]
            g = self.group(key)
            g["entities"] += 1
            if did:
                g["devices"].add(did)
            self.labels[uid] = (
                clean(r.get("name")) or clean(r.get("original_name")) or names.get(did) or uid
            )
        states = get("states")
        self.anchor = self.observed.get("states", 0)
        if not isinstance(states, list):
            self.notes.add("Нет снимка состояний.")
        if isinstance(states, list):
            self.snapshot_counts = sum(r.get("state") in BAD for r in rows(states, 100000))
        for r in rows(states, 100000):
            uid = clean(r.get("entity_id"))
            attrs = obj(r.get("attributes"))
            if uid.startswith("automation.") and attrs.get("id") is not None:
                self.trace_names[ref("automation." + str(attrs["id"]))] = uid
            elif uid.startswith("script."):
                self.trace_names[ref(uid)] = uid
            if uid in self.reg:
                self.state(uid, r, {}, self.anchor, True)
        if any(s not in self.observed for s in ("entities", "integrations", "core")):
            self.notes.add("Реестры HA неполны. Отсутствие интеграции не подтверждено.")
        # Only the last-entry timestamp of an aggregate error is attributable.
        for r in rows(get("errors"), 1000):
            at = numeric(r.get("timestamp")) or numeric(r.get("first_occurred"))
            if at and self.start <= at <= self.end:
                self.log(at, r)
        previous = db.execute(
            "SELECT observed,payload FROM versions WHERE source='zigbee' AND observed<=? ORDER BY id DESC LIMIT 1",
            (self.start,),
        ).fetchone()
        if previous:
            self.zigbee(previous[0], decode(previous[1]), names)
        versions = db.execute(
            """SELECT id FROM versions WHERE source='zigbee'
                AND observed>? AND observed<=? ORDER BY id DESC LIMIT 97""",
            (self.start, self.end),
        ).fetchall()
        if len(versions) > 96:
            self.notes.add("ZHA · показаны последние 96 изменившихся снимков.")
        for (ident,) in reversed(versions[:96]):
            at, payload = db.execute(
                "SELECT observed,payload FROM versions WHERE id=?", (ident,)
            ).fetchone()
            self.zigbee(at, decode(payload), names)

    def zigbee(self, at, data, names):
        if not isinstance(data, list) or not data:
            return
        if at < self.start and "zha" not in self.groups:
            return
        stats = Counter()
        for i, row in enumerate(rows(data, 4096)):
            did = clean(row.get("device_reg_id")) or clean(row.get("ieee"))
            stats["nodes"] += 1
            stats["neighbors"] += int(bool(row.get("neighbors")))
            stats["routes"] += int(bool(row.get("routes")))
            if did:
                label = (
                    names.get(did)
                    or clean(row.get("user_given_name"))
                    or clean(row.get("name"))
                    or "Узел " + str(i + 1)
                )
                for k, unit in (("lqi", "LQI"), ("rssi", "дБм")):
                    self.signal("zha", did, label, unit, row.get(k), at)
        self.group("zha")["info"].update(stats, snapshot=at)

    def log(self, at, row):
        name = clean(row.get("name"))
        match = re.match(r"(?:homeassistant\.components|custom_components)\.([a-z0-9_]+)(?:\.|$)", name)
        key = match.group(1) if match else ("modbus" if name.startswith("pymodbus") else "")
        if not key or key not in self.groups:
            return
        level = clean(row.get("level")).upper()
        timeout = key == "modbus" and re.search(
            r"timeout|timed out|no response|не ответил", str(row.get("message"))[:1500], re.I
        )
        backup = key == "backup" and re.search(
            r"backup agents?.{0,400}(?:not available|unavailable)", str(row.get("message"))[:1800], re.I
        )
        if not timeout and not backup and level not in ("ERROR", "CRITICAL"):
            return
        token = (key, int(at), bool(timeout))
        if token in self.seen or len(self.seen) >= 4096:
            return
        self.seen.add(token)
        if backup:
            self.finding(
                key,
                at,
                "Хранилище копий недоступно",
                "HA сообщил о недоступности получателя резервной копии.",
                advice="Проверьте, где сохранена копия и можно ли её восстановить отдельно от сервера.",
            )
            return
        self.finding(
            key,
            at,
            "Тайм-аут Modbus" if timeout else "Ошибка интеграции",
            "Запись в журнале Home Assistant. Откройте журнал за это время для уточнения.",
        )

    def state(self, uid, row, old, at, initial=False):
        key = self.reg[uid]
        val, before = clean(row.get("state")), clean(old.get("state"))
        attrs = obj(row.get("attributes"))
        if initial or at >= self.anchor:
            self.values[uid] = val
            if clean(attrs.get("friendly_name")):
                self.labels[uid] = clean(attrs["friendly_name"])
        unit = clean(attrs.get("unit_of_measurement")).lower()
        if unit in ("dbm", "дбм"):
            self.signal(key, uid, self.labels[uid], "дБм", val, at)
        elif "linkquality" in uid or uid.endswith("_lqi") or unit == "lqi":
            self.signal(key, uid, self.labels[uid], "LQI", val, at)
        if initial:
            return
        if val == "unavailable":
            if before != val:
                self.incidents.begin(self.sources[uid], uid, at, self.seq)
            self.pending.pop(uid, None)
        else:
            self.incidents.close(uid, at, self.seq if val and val not in BAD else None)
            if val == "unknown" and before not in BAD and uid not in self.pending:
                self.pending[uid] = self.finding(
                    key,
                    at,
                    "Состояние неизвестно",
                    "HA получил неизвестное значение. Проверьте датчик и источник данных.",
                    uid,
                )
            elif val and val not in BAD and uid in self.pending:
                event = self.pending.pop(uid)
                if event:
                    event["until"] = at
                    event["examples"][-1]["until"] = at
        if key == "esphome" and val not in BAD and before not in BAD:
            boot = attrs.get("device_class") == "timestamp" and ("boot" in uid or "uptime" in uid)
            reset = (
                "uptime" in uid
                and numeric(before) is not None
                and numeric(val) is not None
                and numeric(before) > numeric(val) >= 0
            )
            if reset or (boot and before and val and val != before):
                self.finding(
                    key, at, "Возможная перезагрузка", "Изменились показания датчика времени работы.", uid
                )

    def event(self, seq, at, boot, kind, body):
        if self.first is None:
            self.first = at
        if (
            kind in BREAK
            or self.seq is not None
            and (seq != self.seq + 1 or boot != self.boot or at - self.last > 65)
        ):
            self.segment += 1
            if len(self.breaks) < 1024:
                self.breaks.append(at)
            self.stats["gaps"] += 1
            self.incidents.stop(self.last or at)
            self.pending.clear()
            self.commands.clear()
            self.finding(
                "_recording", at, "Граница записи", "Перезапуск, потеря событий или перерыв в журнале."
            )
        if self.first == at and self.seq is None and at - self.start > 65:
            self.incidents.stop(self.start)
        self.seq, self.boot, self.last = seq, boot, at
        self.stats["events"] += 1
        data = obj(body.get("data"))
        uid = clean(data.get("entity_id"))
        if kind == "state_changed" and uid in self.reg:
            key = self.reg[uid]
            self.group(key)["info"]["lastChange"] = at
            if data.get("new_state") is None:
                if at >= self.anchor:
                    self.values.pop(uid, None)
                self.incidents.close(uid, at)
                self.pending.pop(uid, None)
            else:
                self.state(uid, obj(data.get("new_state")), obj(data.get("old_state")), at)
            if key == "mqtt":
                fired = stamp(body.get("occurred"))
                if fired and 0 <= at - fired < 86400:
                    info = self.group(key)["info"]
                    info["haLag"] = max(info.get("haLag", 0), round(at - fired, 2))
        elif kind == "checkpoint":
            self.missing = sorted(obj(body.get("unavailable")))
            self.observed.update(
                {
                    k: max(v, self.observed[k])
                    for k, v in obj(body.get("observed")).items()
                    if k in self.observed and type(v) in (float, int) and 0 < v <= self.end
                }
            )
        elif kind == "system_log_event":
            self.log(at, data)
        elif kind == "integration_status":
            key = domain(body.get("domain"))
            if (
                key
                and not body.get("disabled_by")
                and body.get("state") in ("setup_error", "setup_retry", "migration_error", "failed_unload")
            ):
                self.finding(
                    key,
                    at,
                    "Сбой загрузки интеграции",
                    "Проверьте состояние записи и журнал HA.",
                    source=clean(body.get("entry_id")),
                )
        elif kind == "call_service":
            targets = obj(data.get("service_data")).get("entity_id")
            targets = targets if isinstance(targets, list) else [targets]
            for target in targets[:32]:
                if not isinstance(target, str) or not target.startswith(
                    ("switch.", "fan.", "light.", "climate.", "humidifier.")
                ):
                    continue
                prev = self.commands.pop(target, None)
                if data.get("service") == "turn_on":
                    if prev is not None and 0 <= at - prev <= self.params["repeat_command_s"]:
                        self.finding(
                            self.reg.get(target, "automation"),
                            at,
                            "Повторная команда включения",
                            f"Две команды с интервалом {at - prev:.1f} с. Фактический пуск не подтверждён.",
                            target,
                            "Сверьте трассы и обратную связь. Проверьте условия перед повтором команды.",
                        )
                    if len(self.commands) < 10000:
                        self.commands[target] = at
        elif kind == "trace_batch":
            self.last_trace = at
            for row in rows(body.get("records")):
                steps = [step_path(s.get("path")) for s in rows(row.get("steps")) if s.get("error")]
                token = tuple(clean(row.get(k)) for k in ("domain", "rule", "run"))
                t = numeric(row.get("start"))
                if not t or token in self.traces or not self.start <= t <= self.end:
                    continue
                if row.get("error") or steps or row.get("outcome") in ("error", "failed", "timeout"):
                    if len(self.traces) >= 5000:
                        self.notes.add("Достигнут предел проверки трасс.")
                        break
                    self.traces.add(token)
                    step = next((s for s in steps if s), step_path(row.get("last_step")))
                    self.finding(
                        "script" if token[0] == "script" else "automation",
                        t,
                        "Ошибка выполнения",
                        "Шаг " + step if step else "В трассе HA отмечена ошибка.",
                        self.trace_names.get(token[1], ""),
                        source=(token[1], step),
                    )
        elif kind == "zha_radio" and obj(body.get("energy")):
            info = self.group("zha")["info"]
            info["radioAt"] = at
            info["energy"] = {str(n): numeric(body["energy"].get(str(n))) for n in range(11, 27)}
            for k in ("channel", "wifi_channel", "failure_pct"):
                info[k] = numeric(body.get(k))
        elif kind == "z2m_bridge":
            g = self.group("zigbee2mqtt")
            if body.get("retained") is False and type(obj(body.get("mqtt")).get("connected")) is bool:
                connected = body["mqtt"]["connected"]
                self.group("mqtt")["info"].update(broker=connected, brokerAt=at)
                if connected is False and self.bridge.get("connected") is not False:
                    self.finding("mqtt", at, "Мост потерял связь с брокером", "По данным Zigbee2MQTT.")
                self.bridge["connected"] = connected
            if (
                body.get("kind") == "state"
                and body.get("retained") is False
                and body.get("state") in ("online", "offline")
            ):
                g["info"].update(bridge=body["state"], bridgeAt=at)
        elif kind == "z2m_device" and body.get("retained") is False and not body.get("history"):
            self.group("zigbee2mqtt")["info"]["lastReading"] = at

    def result(self):
        if not self.last or self.first > self.start + 65 or self.last < self.end - 65:
            self.notes.add("Запись покрывает не весь период.")
        if self.stats["gaps"]:
            self.notes.add("В записи есть перерывы.")
        if set(self.missing) & {"entities", "states", "integrations", "core"}:
            self.notes.add("Часть источников HA недоступна. Использован последний доступный снимок.")
        if self.observed.get("states", 0) < self.start:
            self.notes.add("В этом интервале нет подтверждённого снимка состояний.")
        elif self.end - self.observed["states"] > 900:
            self.notes.add("Последний подтверждённый снимок старше 15 минут на конец периода.")
        for uid, value in self.values.items():
            g = self.groups[self.reg[uid]]
            if value:
                g["measured"] += 1
            if value in BAD:
                g[value] += 1
                if len(g["affected"]) < 24:
                    g["affected"].append(dict(name=self.labels[uid], state=value))
        self.outage_cards()
        tail = round(self.end - self.last_trace, 3) if self.last_trace else None
        if tail is not None and tail > self.params["trace_tail_s"]:
            self.notes.add(
                f"Последнее чтение трасс за {tail} с до конца. Поздние запуски могли не попасть в выборку."
            )
        graphs = []
        for (key, uid, name, unit), pts in self.charts.items():
            samples = [pts[i] for i in sorted(pts)]
            graphs.append(dict(key=key, source=uid, name=name, unit=unit, points=samples))
        groups = list(self.groups.values())
        for g in groups:
            g["devices"] = len(g["devices"])
            g["occurrences"] = sum(x["episodes"] for x in g["events"])
            g["events"] = sorted(g["events"], key=lambda e: -e["at"])[: self.params["timeline_limit"]]
            for event in g["events"]:
                event["examples"] = sorted(event["examples"], key=lambda x: -x["at"])
            g["issue"] = bool(
                g["count"]
                or g["unavailable"]
                or g["unknown"]
                or any(
                    k in g["entries"]
                    for k in ("setup_error", "setup_retry", "migration_error", "failed_unload")
                )
            )
        groups.sort(key=lambda g: (not g["issue"], -g["count"], g["key"] not in GUIDE, g["title"]))
        graphs.sort(key=lambda s: (s["key"] != "esphome", -len(s["points"]), -s["points"][-1][0]))
        return dict(
            start=self.start,
            end=self.end,
            observed=self.observed,
            snapshot_at=self.anchor or None,
            snapshot_bad=self.snapshot_counts,
            trace_tail_s=tail,
            analysis=self.params,
            first=self.first,
            last=self.last,
            groups=groups,
            graphs=graphs,
            stats=self.stats,
            notes=sorted(self.notes),
            breaks=self.breaks,
        )


def build(store, start, end, busy=lambda: False):
    if not 0 < start < end <= time.time() + 1 or end - start > 72 * 3600 + 0.001:
        raise ValueError("Недопустимый период")
    view = View(start, end, getattr(store, "options", {}))
    deadline = time.monotonic() + 12
    with closing(read(store)) as db:
        db.execute("BEGIN")
        db.set_progress_handler(lambda: int(busy() or time.monotonic() > deadline), 5000)
        try:
            view.inventory(db)
        except zlib.error as exc:
            raise ValueError("Повреждён снимок") from exc
        floor = db.execute(
            """SELECT received,seq FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?
                            ORDER BY received DESC,seq DESC LIMIT 1 OFFSET ?""",
            (start, end, MAX_EVENTS),
        ).fetchone()
        if floor:
            view.notes.add(
                "Большой журнал. Видна только последняя часть событий. Сузьте период или выгрузите аудит."
            )
        since, skip = floor or (start, -1)
        if not floor:
            view.seed(db, since)
        for i, (seq, t, boot, kind, raw) in enumerate(
            db.execute(
                """SELECT seq,received,boot,kind,body
                FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?
                AND (received>? OR seq>?) ORDER BY received,seq""",
                (since, end, since, skip),
            )
        ):
            if i % 256 == 0 and (busy() or time.monotonic() > deadline):
                raise TimeoutError()
            if kind in {
                "state_changed",
                "call_service",
                "checkpoint",
                "integration_status",
                "trace_batch",
                "system_log_event",
                "zha_radio",
                "z2m_bridge",
                "z2m_device",
            }:
                body = obj(json.loads(raw))
            else:
                body = {}
            view.event(seq, t, boot, kind, body)
    return view.result()
