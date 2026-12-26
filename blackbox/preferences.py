"""Local overrides for diagnostic options exposed through HA Ingress."""
import json
import re
import secrets
from contextlib import closing

if __package__:
    from .diagnostic_metrics import ANALYSIS, BOUNDS
else:
    from diagnostic_metrics import ANALYSIS, BOUNDS

if __package__:
    from .observation import ENTITY, IEEE, button_topics, ieee_id
    from .vault import atomic
else:
    from observation import ENTITY, IEEE, button_topics, ieee_id
    from vault import atomic


DEFAULTS = dict(trace_capture=True, auto_diagnostics=True, z2m_nodes=False, z2m_inventory=False, feedback="", z2m_buttons="", colocated="",
                critical_loads="", wifi_channel_entity="", **ANALYSIS)


def validate(key, value):
    if key not in DEFAULTS:
        raise ValueError("Неизвестный параметр диагностики.")
    if key in BOUNDS:
        _, lo, hi = BOUNDS[key]
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError(f"Допустимы целые числа от {lo} до {hi}.")
        return value
    if isinstance(DEFAULTS[key], bool):
        if type(value) is not bool:
            raise ValueError("Ожидается переключатель.")
        return value
    if not isinstance(value, str) or len(value) > (2048 if key == "z2m_buttons" else 4096):
        raise ValueError("Значение слишком длинное.")
    if not value.strip():
        return ""
    if key == "wifi_channel_entity":
        if not re.fullmatch(r"sensor\.[a-z0-9_]{1,160}", value.strip()):
            raise ValueError("Укажите датчик вида sensor.wifi_channel или очистите поле.")
        return value.strip()

    entries = [part.strip() for part in value.split(",")]
    maximum = 16 if key == "z2m_buttons" else 64
    if len(entries) > maximum or any(not v for v in entries):
        raise ValueError(f"Допускается до {maximum} записей без пустых строк.")
    result = []
    addresses = set()
    topics = set()
    for entry in entries:
        if key == "z2m_buttons":
            address, _, name = entry.partition("=")
            address, name = address.strip().lower(), name.strip()
            entry = address + "=" + name
            if not IEEE.fullmatch(address) or not button_topics(entry, "check"):
                raise ValueError("Проверьте IEEE-адрес и точное имя кнопки без /, + и #.")
            if address in addresses or name in topics:
                raise ValueError("Адрес или тема этой кнопки уже добавлены.")
            addresses.add(address)
            topics.add(name)
        elif key == "feedback":
            pair = [s.strip() for s in entry.split("=")]
            if (len(pair)!=2 or not all(ENTITY.fullmatch(k) for k in pair)
                    or not pair[0].startswith(("switch.","light.","fan.","input_boolean."))
                    or not pair[1].startswith("binary_sensor.") or pair[0] in addresses):
                raise ValueError("Нужна одна связь нагрузки с binary_sensor для каждого выхода.")
            addresses.add(pair[0])
            entry = "=".join(pair)
        elif key == "colocated":
            pair = [s.strip() for s in entry.split("+")]
            if len(pair) != 2 or pair[0] == pair[1] or not all(ENTITY.fullmatch(k) for k in pair):
                raise ValueError("Выберите две разные сущности с идентификаторами HA.")
            if "+".join(reversed(pair)) in result:
                raise ValueError("Эта пара уже добавлена.")
            entry = "+".join(pair)
        elif not ENTITY.fullmatch(entry):
            raise ValueError("Нужен идентификатор HA, например switch.pump.")
        if entry in result:
            raise ValueError("Такая запись уже есть.")
        result.append(entry)
    return ",".join(result)


class Preferences:
    def __init__(self, store):
        self.store = store
        self.path = store.path.with_name("diagnostics.json")
        self.base = dict(store.options)
        self.overrides = {}
        self.warning = False
        self.revision = secrets.token_hex(12)
        for key, default in DEFAULTS.items():
            try:
                self.base[key] = validate(key, self.base.get(key, default))
            except ValueError:
                self.base[key] = default
                self.warning = True
        self.base_warning = self.warning
        try:
            if self.path.is_symlink() or self.path.stat().st_size > 65536:
                raise ValueError()
            raw = json.loads(self.path.read_bytes())
            if not isinstance(raw, dict):
                raise ValueError()
            self.overrides = {k: validate(k, v) for k, v in raw.items()}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError):
            self.warning = True
        self.store.options = {**self.base, **self.overrides}

    def public(self):
        return dict(revision=self.revision, warning=self.warning, overrides=sorted(self.overrides),
                    values={k: self.store.options[k] for k in DEFAULTS})

    def save(self, rec, revision, key, value):
        if revision != self.revision:
            raise RuntimeError("Настройки изменились в другой вкладке. Проверьте значения и повторите.")
        changes = dict(self.overrides)
        connect=False
        if key == "analysis":
            if value == "ha":
                for option in ANALYSIS:
                    changes.pop(option, None)
            else:
                if not isinstance(value, str) or len(value) > 1024:
                    raise ValueError("Неверный формат параметров анализа.")
                values = json.loads(value)
                if not isinstance(values, dict) or set(values) != set(ANALYSIS):
                    raise ValueError("Нужен полный набор параметров анализа.")
                changes.update({k: validate(k, v) for k, v in values.items()})
        elif key == "auto_setup":
            fleet=rec.bridge.auto.fleet
            expected=rec.bridge.base or (fleet.suggested if fleet else "")
            if not expected or value!=expected or rec.bridge.scanning():
                raise RuntimeError("Проверьте выбранный мост и завершение запроса карты.")
            connect=not rec.bridge.base
            changes.update(auto_diagnostics=True,z2m_inventory=True,z2m_nodes=True)
        elif key == "reset" and value == "ha":
            changes.clear()
        else:
            changes[key] = validate(key, value)
        new = {**self.base, **changes}
        diff = {k for k in DEFAULTS if new[k] != self.store.options[k]}
        if diff & {"z2m_buttons","z2m_inventory"} and rec.bridge.scanning():
            raise RuntimeError("Дождитесь окончания запроса карты.")
        if "wifi_channel_entity" in diff and (rec.radio.busy or rec.radio.pending):
            raise RuntimeError("Дождитесь окончания измерения радиоэфира.")
        # Save the optional bridge only after persisting the chosen collection settings.
        atomic(self.path, json.dumps(changes, ensure_ascii=False).encode())
        if connect:
            try:
                rec.bridge.configure(value)
            except (OSError,ValueError,RuntimeError):
                atomic(self.path,json.dumps(self.overrides,ensure_ascii=False).encode())
                raise
        self.store.options = new
        self.overrides = changes
        self.revision = secrets.token_hex(12)
        self.warning = self.base_warning
        if "trace_capture" in diff:
            rec.traces.configure(new["trace_capture"])
        if "wifi_channel_entity" in diff:
            rec.radio.set_sensor(new["wifi_channel_entity"])
        if "z2m_nodes" in diff:
            rec.bridge.clear_nodes()
        if "z2m_inventory" in diff:
            rec.bridge.clear_catalog()
        if diff & {"z2m_buttons","z2m_inventory"}:
            rec.bridge.reload_buttons()
        if "auto_diagnostics" in diff:
            if not new["auto_diagnostics"]:
                rec.bridge.auto.cancel("disabled")
            rec.bridge.auto.dirty.set()
        if diff & {"z2m_inventory","auto_diagnostics","colocated","critical_loads"} and hasattr(rec,"refresh_diagnostics"):
            rec.refresh_diagnostics.set()
        if diff and hasattr(rec,"emit"):
            rec.emit("collection_status", {k:(new[k] if type(new[k]) in (bool,int) else len(new[k].split(",")) if new[k] else 0)
                                           for k in sorted(diff)})
        return self.public()


def choices(store, base):
    """Last local snapshots only. No raw device metadata, state values or active scans."""
    if __package__:
        from .archive import read, decode
    else:
        from archive import read, decode

    with closing(read(store)) as db:
        def rows(source):
            row = db.execute("SELECT payload FROM versions WHERE source=? ORDER BY id DESC LIMIT 1",
                             (source,)).fetchone()
            data = decode(row[0]) if row else []
            return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
        states = rows("states")
        registry = rows("entities")
        devices = rows("devices")
    ids = {r["entity_id"]: r for r in registry if isinstance(r.get("entity_id"), str)}
    entities = []
    for row in states:
        uid = row.get("entity_id")
        if not isinstance(uid, str) or not ENTITY.fullmatch(uid) or uid.startswith(("automation.", "script.", "person.", "device_tracker.")):
            continue
        if ids.get(uid, {}).get("disabled_by"):
            continue
        attrs = row.get("attributes")
        label = attrs.get("friendly_name") if isinstance(attrs, dict) else None
        entities.append([uid, label[:100] if isinstance(label, str) else uid])
    names = {r.get("id"): r.get("name_by_user") or r.get("name") for r in devices if isinstance(r.get("id"),str)}
    buttons = {}
    if base:
        for row in registry:
            addr = ieee_id(row)
            if addr and row["unique_id"].endswith("_"+base):
                label = names.get(row.get("device_id"))
                buttons[addr] = label[:100] if isinstance(label,str) else addr
    return dict(entities=sorted(entities, key=lambda x:x[1].casefold())[:4500],
                addresses=sorted(buttons.items(), key=lambda x:x[1].casefold())[:512],
                limited=len(entities)>4500 or len(buttons)>512)


def mqtt_device(store, base, address):
    if __package__:
        from .archive import read, decode
    else:
        from archive import read, decode
    with closing(read(store)) as db:
        row = db.execute("SELECT payload FROM versions WHERE source='entities' ORDER BY id DESC LIMIT 1").fetchone()
        data = decode(row[0]) if row else []
    matches = {r["device_id"] for r in data if isinstance(r,dict) and ieee_id(r)==address
               and r["unique_id"].endswith("_"+base) and isinstance(r.get("device_id"),str)}
    if len(matches)!=1:
        raise ValueError()
    return matches.pop()
