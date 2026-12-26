"""Read-only adapters over the existing HA snapshot. No device I/O."""
import json
from collections import defaultdict

# Optional collectors register here. Never infer a missing integration from one failed API.
ADAPTERS={}
def module(key,title):
    def register(fn):
        ADAPTERS[key]=(title,fn)
        return fn
    return register

class Inventory:
    def __init__(self,src,missing):
        self.src=src
        self.missing=missing
        self.states={r["entity_id"]:r for r in src.get("states",[]) if isinstance(r,dict) and r.get("entity_id")}
        self.by_platform=defaultdict(set)
        self.entries=defaultdict(list)
        self.domains=set(src.get("core",{}).get("components") or [])
        for r in src.get("entities",[]):
            if r.get("entity_id") and not r.get("disabled_by"):
                self.by_platform[r.get("platform")].add(r["entity_id"])
        for r in src.get("integrations",[]):
            self.entries[r.get("domain")].append(r.get("state"))
        self.known=self.domains|set(self.entries)|set(self.by_platform)

    def needs(self,*keys):
        return [k for k in keys if k not in self.src or k in self.missing]

def status(level,note,**extra):
    return dict(level=level,note=note,**extra)

@module('core','Home Assistant')
def core(inv):
    missing=inv.needs("states","devices","entities","integrations","areas","core")
    if "states" in missing:return status("unavailable","Состояния не получены")
    text=f"{len(inv.states)} состояний · {len(inv.src.get('devices',[]))} устройств"
    if missing:text+=" · нет данных "+", ".join(missing)
    return status("partial" if missing else "available",text)

@module('logic','Автоматизации и сценарии')
def logic(inv):
    files=inv.src.get("yaml",{})
    ok=sum(isinstance(f,dict) and f.get('status')=='ok' for f in files.values())
    gaps=sum(isinstance(f,dict) and f.get('status') not in ('ok','directory') for f in files.values())
    names=[k for k in inv.states if k.startswith(('automation.','script.'))]
    if not ok and not names:return status('unavailable','Нет доступных файлов и состояний')
    return status('partial' if gaps or not ok or 'states' not in inv.src else 'available',
        f"{len(names)} объектов · {ok} файлов YAML"+(f" · пропусков {gaps}" if gaps else "")+" · связи по конфигурации, запуски отдельно в activity.json → traces")

@module('errors','Системный журнал')
def errors(inv):
    if inv.needs('errors'):return status('unavailable','Журнал HA недоступен')
    return status('available',f"{len(inv.src['errors'])} групп в текущем журнале HA")

@module('reports','Обновления показаний')
def reports(inv):
    rows=[v for k,v in inv.states.items() if k.startswith(('sensor.','binary_sensor.'))]
    n=sum(bool(r.get('last_reported')) for r in rows)
    return status('available' if n and n==len(rows) else 'partial' if n else 'unavailable',
                  f"Последний отчёт доступен у {n} из {len(rows)} датчиков · между снимками возможны повторы")

@module('backup','Резервные копии')
def backup(inv):
    names=inv.by_platform['backup'] | {k for k in inv.states if k.startswith(('sensor.backup_','event.backup_'))}
    visible=sorted(names & inv.states.keys())
    if not visible:return status("unavailable","Нет показателей резервирования в HA. Наличие копий неизвестно")
    return status("partial",f"Показателей HA — {len(visible)} · восстановление не проверяется",entities=visible)

def detect(inv,key):
    if key not in inv.known:
        if inv.needs('core','integrations','entities'):return status('unknown','Недостаточно данных для обнаружения')
        return status('absent','Не обнаружено в HA')
    if inv.entries.get(key) and 'loaded' not in inv.entries[key]:
        return status('unavailable','Интеграция найдена, но HA не подтвердил загрузку')
    return None

@module('zha','Zigbee · ZHA')
def zha(inv):
    rows=inv.src.get("zigbee",[])
    if not rows:return detect(inv,'zha') or status("unavailable","Нет данных ZHA о сети")
    n=sum(bool(r.get('neighbors')) for r in rows)
    m=sum(bool(r.get('routes')) for r in rows)
    return status("available" if n and m and not inv.needs('zigbee') else "partial",
        f"Устройств {len(rows)} · с соседями {n} · с маршрутами {m}. Кеш ZHA, без пути пакета")

def platform(key,title,limits):
    @module(key,title)
    def inspect(inv):
        absent=detect(inv,key)
        if absent:return absent
        rows=inv.by_platform[key]&inv.states.keys()
        offline=sum(inv.states[x].get("state") in ("unknown","unavailable") for x in rows)
        return status('partial' if rows else 'unavailable',
                      f"{len(rows)} состояний HA · без данных {offline}. "+limits)

platform("esphome","ESPHome","Нет исходников прошивки и внутренних логов")
platform("modbus","Modbus","Без кадров шины и счётчиков CRC")
platform("mqtt","MQTT","Без содержимого всех топиков")
platform("frigate","Frigate","Без видео и внутренних логов регистратора")
platform("bluetooth","Bluetooth","Без перехвата радиообмена")
platform("matter","Matter","Без протокольных трассировок")
platform("thread","Thread","Без полного графа маршрутов")

@module("zigbee2mqtt","Zigbee2MQTT")
def bridge(inv):
    hints=[d for d in inv.src.get('devices',[]) if 'zigbee2mqtt' in
           ' '.join(str(d.get(k,'')) for k in ('manufacturer','model','name')).lower()]
    if hints:return status('partial','В реестре HA есть признаки моста. Данные подписки показаны в разделе радиоэфира.')
    if 'mqtt' in inv.known:return status('unknown','Наличие MQTT не подтверждает наличие Zigbee2MQTT')
    return detect(inv,'zigbee2mqtt') or status('partial','Состояние подписки см. в разделе радиоэфира')

def coverage(src,missing):
    inv=Inventory(src,missing)
    rows=[]
    for key,(title,fn) in ADAPTERS.items():
        try:row=fn(inv)
        except (KeyError,ValueError,TypeError,AttributeError):
            row=status('unknown','Формат данных не распознан')
        rows.append(dict(key=key,title=title,**row))
    return rows

def from_snapshot(snapshots,missing,base=""):
    src={k:json.loads(v) for k,v in snapshots.items() if k in
         ('states','entities','devices','integrations','core','errors','zigbee','areas','yaml')}
    rows=coverage(src,missing)
    if base and 'states' in src and 'entities' in src:
        if __package__:
            from .z2m import link_quality
        else:
            from z2m import link_quality
        for row in rows:
            if row["key"]=="zigbee2mqtt":
                row["lqi"]=link_quality(base,src["entities"],src["states"])
                if row["lqi"]["enabled"] or row["lqi"]["disabled"]:
                    row.update(level="partial",note="Датчики LQI обнаружены в реестре HA. Сводка в разделе радиоэфира.")
    return rows
