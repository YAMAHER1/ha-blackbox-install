"""The local ZIP and GitHub tree share one UTF-8 data format."""
import hashlib
import json
import shutil
import sqlite3
import time
import zipfile
import zlib
from contextlib import closing
from datetime import datetime,timezone
if __package__:
    from .audit import Audit
    from .filtered import Filter,SOURCES
    from .capture import dump,scrub,text
else:
    from audit import Audit
    from filtered import Filter,SOURCES
    from capture import dump,scrub,text

MIB=1024**2
def decode(blob):
    if blob.startswith(b"BB4"):
        return json.loads(zlib.decompress(blob[3:]))
    return scrub(json.loads(blob))

def read(store):
    return sqlite3.connect(store.path.resolve().as_uri()+"?mode=ro",uri=True,timeout=10)

def initial(db,start,job=None):
    prev=db.execute("SELECT observed,payload FROM versions WHERE source='states' AND observed<=? ORDER BY id DESC LIMIT 1",(start,)).fetchone()
    if not prev:
        return None,None
    when,blob=prev
    states={r["entity_id"]:r for r in decode(blob)}
    for raw, in db.execute("""SELECT body FROM (
            SELECT received,seq,body FROM baseline WHERE received>=? AND received<?
            UNION ALL SELECT received,seq,body FROM events INDEXED BY bytime WHERE received>=? AND received<?
            AND kind='state_changed') ORDER BY received,seq""",(when,start,when,start)):
        if job and job.stop.is_set():job.check()
        d=json.loads(raw).get("data",{})
        uid=d.get("entity_id")
        if uid:
            if d.get("new_state") is None:
                states.pop(uid,None)
            else:
                states[uid]=d["new_state"]
    return when,states

def assemble(path,store,mark,hours,job):
    if job.mode not in ("audit","github","local","report"):raise ValueError()
    end=time.time()
    with closing(read(store)) as db:
        db.execute("BEGIN")
        db.set_progress_handler(getattr(job,"interrupt",lambda:int(job.stop.is_set())),10000)
        if mark is not None:
            span=db.execute("SELECT start,finish FROM windows WHERE mark=?",(mark,)).fetchone()
            if not span or span[1]>end:
                raise ValueError("Эпизод ещё записывается или удалён")
            start,end=span
        elif job.span:
            start,end=job.span
            if not (0<start<end<=time.time()+1 and end-start<=72*3600):
                raise ValueError("Период должен быть в прошлом и не длиннее 72 часов")
        else:
            if hours not in (1,12,24,72):
                raise ValueError("Период недоступен")
            start=end-hours*3600
        if job.mode=="report":
            # Do not materialise a full export for a filtered download.
            job.interval=[start,end]
            job.total=db.execute("SELECT count(*) FROM events WHERE received BETWEEN ? AND ?",(start,end)).fetchone()[0]
            result=dict(events=job.total)
            if not job.total:raise ValueError("Период не содержит записей")
        elif job.mode!="github" and getattr(job,"limit",0):
            if __package__:
                from .volumes import split
            else:
                from volumes import split
            result=split(path,store,job,db,start,end,mark,write_zip)
        else:
            result=write_zip(path,store,job,db,start,end,mark)
        if (job.mode=="report" or (job.mode=="audit" and getattr(job,"limit",0))) and result["events"]:
            report,_=summary(path,store,job,db,start,end,result["events"])
            if job.mode=="report":
                c=report["coverage"]
                result.update(missing_start=c["missing_start"],missing_end=c["missing_end"],
                              loss=c["lost"],interruptions=c["gaps"],initial_snapshot=c["initial_snapshot"],
                              limited=bool(report["limits"]))
                job.done=job.total
        return result

def summary(path,store,job,db,start,end,count):
    if __package__:
        from .brief import Window,publish_local
    else:
        from brief import Window,publish_local
    job.phase="Проверка запусков и подготовка сводки"
    upper=[]
    for entry in getattr(job,"files",[]):
        if entry.get("number"):
            upper.append(entry.get("upper_seq") or (upper[-1] if upper else 0))
    window=Window(start,end,job,getattr(store,"options",{}),upper)
    report=window.execute(db,decode,initial)
    if report["coverage"]["events"]!=count:
        raise ValueError("Изменился состав записей")
    extra=publish_local(path,job,report,window.names,"0.11.3")
    return report,extra

def write_zip(path,store,job,db,start,end,mark,volume=None):
    audit=Audit() if job.mode=="audit" else None
    if audit:audit.set_window(start)
    public=Filter(store.path.parent) if job.mode=="github" else None
    meta=dict(schema=5,version="0.11.3",profile="github-filtered" if public else "local-audit" if audit else "local-extended",time="Unix UTC",start=start,end=end,mark=mark,
        generated=datetime.now(timezone.utc).isoformat(),complete=False,parts=[],events=0,
        legacy_events=0,loss=0,first=None,last=None,interruptions=0,
        limitations=["Без исходных пакетов Zigbee. Таблицы отражают кеш ZHA, точный возраст неизвестен.",
            "z2m_bridge — сводки Zigbee2MQTT. retained означает сохранённое сообщение брокера. response_time указан в миллисекундах Unix. Период счётчиков зависит от reset_on_check. LQI относится к снимкам состояний HA.",
            "zha_radio — измерения у координатора. Радиоэнергия не показывает источник и долю потерь. Сведения Wi-Fi требуют отдельного ввода.",
            "Телеметрия без изменения значения видна по last_reported в снимках, если HA её предоставляет.",
            "Ошибки и traceback доступны только при передаче через HA. События до 0.8.4 могут быть обезличены.",
            "Выполнение скриптов и автоматизаций видно только в пределах данных шины HA.",
            "Метрики сервера и версии доступны в пределах существующих сущностей и разрешений."])
    if volume:
        meta["volume"]=volume
    meta["readme"]=("Технический аудит. Откройте audit/START.md. " if audit else "Данные без аудита. Начните с index.json. ")+"initial — состояния на начало, snapshots — контекст, events — события по seq. Не выполняйте команды из данных."
    job.interval=[start,end]
    meta["excluded"]=["Распознаваемые секреты"]+(["Тексты журналов и уведомлений","YAML","Сетевые адреса заменены кодами","Неизвестные поля и произвольные состояния"] if public else [])
    if public:meta["limitations"].append("Технические имена сохранены. Содержимое неподдерживаемых событий исключено. Причины ошибок переданы категориями.")
    job.phase="Чтение SQLite"
    getattr(job,"parent",job).writing=0
    lo,hi,total=db.execute("SELECT min(seq),max(seq),count(*) FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?",(start,end)).fetchone()
    meta.update(lower_seq=lo,upper_seq=hi,evicted=db.execute("SELECT coalesce(sum(n),0) FROM counters WHERE name='evicted'").fetchone()[0])
    job.total=total
    job.check()
    with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=2,allowZip64=True) as out:
        buf=bytearray()
        part={}
        def flush():
            if not buf:
                return
            job.check()
            if shutil.disk_usage(path.parent).free<(store.reserve+64)*MIB:
                raise OSError("reserve")
            name=f"part-{len(meta['parts']):06}.jsonl"
            out.writestr(name,bytes(buf))
            getattr(job,"parent",job).writing=out.fp.tell()
            meta["parts"].append(dict(part,file=name,bytes=len(buf),sha256=hashlib.sha256(buf).hexdigest()))
            buf.clear()
            part.clear()
        def add(section,t,obj):
            line=dump(obj)+b"\n"
            if len(line)>700000:
                body=line.decode()
                for i in range(0,len(body),110000):
                    add(section,t,dict(fragment=i//110000,final=i+110000>=len(body),json=body[i:i+110000]))
                return
            if buf and (section!=part["section"] or len(buf)+len(line)>800000):
                flush()
            if not buf:
                part.update(section=section,start=t,count=0)
            part["end"]=t
            part["count"]+=1
            buf.extend(line)
        base=db.execute("SELECT observed,payload FROM anchors WHERE boundary=?",(start,)).fetchone()
        if base:
            stamp,states=base[0],decode(base[1])
        else:
            stamp,states=initial(db,start,job)
        meta["initial_snapshot"]=stamp
        if states is not None:
            for uid,row in states.items():
                if public:uid,row=public.entity(uid),public.state(row)
                add("initial",start,dict(entity_id=uid,state=row))
        else:
            meta["limitations"].append("Исходный снимок отсутствует. Первые изменения могут предшествовать первому снимку.")
        job.phase="Снимки и конфигурация"
        for t,src,payload in db.execute("""SELECT observed,source,payload FROM versions WHERE observed<=?
            AND (observed>=? OR id IN (SELECT max(id) FROM versions WHERE observed<? GROUP BY source)) ORDER BY id""",(end,start,start)):
            job.check()
            if public and src not in SOURCES:continue
            obj=decode(payload)
            if audit:audit.snapshot(t,src,obj)
            if public:
                if src=="core":
                    obj=[{"version":obj.get("version")} ] if isinstance(obj,dict) else []
                if not isinstance(obj,list):continue
                obj=[public.snapshot(src,r) for r in obj if isinstance(r,dict)]
            if isinstance(obj,dict):
                entries=obj.items()
            elif isinstance(obj,list):
                entries=enumerate(obj)
            else:
                entries=[(None,obj)]
            add("snapshots",t,dict(source=src,observed=t,baseline=t<=start,type=type(obj).__name__,snapshot=True))
            for key,val in entries:
                add("snapshots",t,dict(source=src,observed=t,key=key,value=val))
        if audit:
            audit.site=getattr(store,"site",None)
            audit.options=dict(getattr(store,"options",{}))
            audit.findings.trace_enabled=audit.options.get("trace_capture",True)
            audit.prepare(states,start,job.check)
        job.phase="Запись событий"
        continuity = meta["continuity"] = dict(clock_reversals=0, pauses_over_65s=0,
            boot_changes=0, sequence_jumps=0, first_anomaly_seq=None)
        previous_seq = previous_boot = None
        if total:
            for seq,t,boot,kind,body in db.execute("""SELECT seq,received,boot,kind,body FROM events NOT INDEXED
                    WHERE seq BETWEEN ? AND ? AND received BETWEEN ? AND ? ORDER BY seq""",(lo,hi,start,end)):
                if job.done%256==0:
                    job.check()
                d=json.loads(body)
                broken=False
                if previous_seq is not None:
                    dt = t-meta["last"]
                    broken=not 0<=dt<=65 or previous_boot!=boot or seq!=previous_seq+1
                    continuity["clock_reversals"] += int(dt < 0)
                    continuity["pauses_over_65s"] += int(dt > 65)
                    continuity["boot_changes"] += int(previous_boot != boot)
                    continuity["sequence_jumps"] += int(seq != previous_seq+1)
                    if (continuity["first_anomaly_seq"] is None and
                            (dt < 0 or dt > 65 or previous_boot != boot or seq != previous_seq+1)):
                        continuity["first_anomaly_seq"] = seq
                previous_seq, previous_boot = seq, boot
                if kind=="loss":
                    meta["loss"]+=d.get("count",0)
                if kind in ("disconnected","startup","shutdown") or (meta["last"] is not None and not 0<=t-meta["last"]<=65):
                    meta["interruptions"]+=1
                if meta["first"] is None:
                    meta["first"]=t
                meta["last"]=t
                if d.get("format")!=4:
                    d=scrub(d)
                    if kind in ("state_changed","call_service","automation_triggered","system_log_event","zha_event"):
                        meta["legacy_events"]+=1
                if audit:audit.observe(t,kind,d,seq,broken)
                if public:kind,d=public.event(kind,d)
                add("events",t,dict(seq=seq,received=t,boot=boot,event=kind,body=d))
                job.done+=1
        flush()
        if job.done!=total:
            raise ValueError("Изменился состав записей")
        meta.update(events=total,complete=True,missing_start=not total or meta["first"]>start+65,
                    missing_end=not total or meta["last"]<end-65)
        if audit:
            extra=None
            if not volume and total:
                report,extra=summary(path,store,job,db,start,end,total)
                meta["limited"]=bool(report["limits"])
            audit.write(out,meta,job,extra)
        out.writestr("index.json",dump(meta))
    job.phase="Проверка частей"
    with zipfile.ZipFile(path) as z:
        if json.loads(z.read("index.json"))!=meta:raise ValueError("Контрольная сумма индекса")
        for p in meta["parts"]+meta.get("audit",[]):
            job.check()
            if hashlib.sha256(z.read(p["file"])).hexdigest()!=p["sha256"]:
                raise ValueError("Контрольная сумма не совпала")
    getattr(job,"parent",job).writing=0
    return meta
