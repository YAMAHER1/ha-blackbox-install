import asyncio
import base64
import os
import html, hashlib, zipfile
import secrets
import shutil
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime,timezone,timedelta
from pathlib import Path
from aiohttp import web,ClientError
if __package__:
    from .overview import build as owner_view
    from .archive import assemble,read
    from .preferences import choices
    from .paths import history
    from .mesh import build_view,zha_map
    from .github_export import Export,send,PublishError
else:
    from overview import build as owner_view
    from archive import assemble,read
    from preferences import choices
    from paths import history
    from mesh import build_view,zha_map
    from github_export import Export,send,PublishError

class Cancelled(Exception):
    pass

class RecordingFirst(Exception):
    pass


class Job:
    def __init__(self,mode,span,repo,rec=None):
        self.mode,self.span,self.repo=mode,span,repo
        self.interval=span
        self.package=self.digest=None
        self.approved=self.ready=False
        self.detail=""
        self.bytes=0
        self.stop=threading.Event()
        self.phase="Подготовка"
        self.total=self.done=0
        self.committing=False
        self.active=True
        self.download=self.link=None
        self.files=[]
        self.hashes={}
        self.limit=0
        self.ident=secrets.token_hex(12)
        self.rec=rec
        self.started=time.monotonic()
        self.finished=self.expires=None
        self.completed=0
        self.quality=""
        self.diagnosis=None
        self.local_findings=None
        self.report=self.report_details=None
        self.pressure=""
        self.next_io=0
        self.failure=None
        self.high=0
        self.loop_thread=threading.get_ident()

    def percent(self):
        if not self.active:
            return 100 if self.download or self.ready or self.link else self.high
        if self.total:
            self.high=max(self.high,min(99,int(99*self.done/self.total)))
        return self.high

    def interrupt(self):
        if self.stop.is_set():return 1
        if self.rec and time.monotonic()>=self.next_io:
            try:self.check()
            except RecordingFirst as exc:
                self.failure=str(exc)
                return 1
            except Cancelled:return 1
        return 0

    def check(self):
        if self.stop.is_set():raise Cancelled()
        if not self.rec or threading.get_ident()==self.loop_thread:return
        rec=self.rec
        since=time.monotonic()
        while True:
            if self.stop.is_set():raise Cancelled()
            now=time.monotonic()
            if now>=self.next_io:
                self.next_io=now+0.5
                wal=rec.store.path.with_name(rec.store.path.name+"-wal")
                try:
                    wal_size=wal.stat().st_size
                except FileNotFoundError:
                    wal_size=0
                free=shutil.disk_usage(wal.parent).free
                if free<(rec.store.reserve+64)*1048576:
                    raise RecordingFirst("Выгрузка остановлена для сохранения резерва диска")
                if wal_size>=min(256*1048576,rec.store.cap//4):
                    raise RecordingFirst("Выгрузка остановлена из-за роста WAL. Выберите меньший период")
            ratio=rec.q.qsize()/rec.q.maxsize
            if rec.failed or rec.stop or ratio>=0.8 or now-since>=20:
                raise RecordingFirst("Выгрузка остановлена для защиты записи. Повторите позже")
            if ratio>=0.6:
                self.pressure="Пауза · приоритет записи"
                self.stop.wait(0.25)
                continue
            # A single slow commit should not suspend an otherwise healthy writer.
            delay=0.08 if ratio>=0.3 else 0.02 if ratio>=0.1 else 0
            if ratio>=0.01 and rec.store.last_ms>500:delay=max(delay,0.04)
            self.pressure="Сборка замедлена · приоритет записи" if delay else ""
            if delay and self.stop.wait(delay):raise Cancelled()
            return

def transfer_part(j, path, name, offset, limit, meta):
    """Read an immutable export in a worker. Never decode ZIP bytes as text."""
    def fingerprint(f):
        s=os.fstat(f.fileno())
        return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)
    with path.open("rb") as f:
        key=fingerprint(f)
        total=key[2]
        if offset<0 or (offset and offset>=total) or not 1<=limit<=196608:
            raise ValueError()
        cached=j.hashes.get(path)
        if not cached or cached[0]!=key:
            h=hashlib.sha256()
            while buf:=f.read(262144):
                h.update(buf)
            cached=key,h.hexdigest()
        info=dict(file=name,total_bytes=total,sha256=cached[1],encoding="base64")
        if not meta:
            f.seek(offset)
            buf=f.read(limit)
            end=offset+len(buf)
            if end!=min(offset+limit,total):
                raise OSError()
            info.update(offset=offset,size=len(buf),next_offset=end if end<total else None,
                        chunk_sha256=hashlib.sha256(buf).hexdigest(),
                        data=base64.b64encode(buf).decode("ascii"))
        if fingerprint(f)!=key:
            raise OSError()
        j.hashes[path]=cached
        return info


def panel(rec,peer="172.30.32.2",options=None):
    store=rec.store
    csrf=secrets.token_hex(24)
    opts=options or {}
    export=Export(opts,peer,csrf,store.path.parent)
    folder=store.path.parent/"exports"
    folder.mkdir(exist_ok=True,mode=0o700)
    if folder.is_symlink():
        raise ValueError()
    job=task=None
    export.locked=lambda:bool(job and (job.active or job.ready))
    rec.radio.paused=lambda:bool(job and job.active) or rec.bridge.scanning()
    retry=set()
    def remove_file(file):
        try:
            file.unlink(missing_ok=True)
            retry.discard(file)
        except OSError:
            retry.add(file)

    def discard(j):
        if j:
            for file in folder.glob("bb4-"+j.ident+"*"):
                if file.is_file():remove_file(file)
    def release(j,reason):
        discard(j)
        j.package=j.download=j.expires=None
        j.report=j.report_details=None
        j.ready=False
        j.files=[]
        j.completed=j.bytes=0
        j.quality=""
        j.phase=reason

    def expire():
        if job and not job.active and job.expires and time.time()>=job.expires:
            release(job,"Срок хранения истёк · выгрузка удалена")

    async def janitor(app):
        async def watch():
            while True:
                await asyncio.sleep(30)
                async with lock:
                    for file in list(retry):remove_file(file)
                    try:expire()
                    except OSError:pass  # Retry if a download still has a file open.
        timer=asyncio.create_task(watch())
        yield
        timer.cancel()
        await asyncio.gather(timer,return_exceptions=True)

    def clean():
        for f in folder.glob("bb4-*"):
            if not f.is_file() or f.suffix not in (".zip",".json",".md"):continue
            remove_file(f)
        for f in folder.iterdir():
            if f.is_dir() and len(f.name)==24 and all(c in "0123456789abcdef" for c in f.name) and not f.is_symlink() and (f/"index.json").exists() and time.time()-f.stat().st_mtime>86400:
                shutil.rmtree(f)
    clean()
    @web.middleware
    async def access(request,handler):
        if request.remote!=peer:
            raise web.HTTPForbidden()
        if request.path=="/credential" and not opts.get("settings_unlocked"):
            raise web.HTTPForbidden(text="Для настройки временно включите settings_unlocked.")
        if request.method=="POST":
            form=await request.post()
            if form.get("token")!=csrf:
                raise web.HTTPForbidden()
        response=await handler(request)
        response.headers["Cache-Control"]="no-store"
        response.headers["Referrer-Policy"]="no-referrer"
        return response
    app=web.Application(middlewares=[access])
    app.router.add_get("/credential",export.settings)
    app.router.add_post("/credential",export.manage)
    async def offline(req):
        return web.FileResponse(Path(__file__).with_name("offline.html"),headers={"Content-Disposition":"attachment; filename=blackbox-bb2.html"})
    app.router.add_get("/offline",offline)
    def marks():
        with closing(read(store)) as db:
            return db.execute("SELECT mark,start,finish FROM windows ORDER BY mark DESC").fetchall()
    def delete(ts):
        with closing(sqlite3.connect(store.path,timeout=10)) as db,db:
            db.execute("DELETE FROM anchors WHERE boundary IN (SELECT start FROM windows WHERE mark=?)",(ts,))
            for tab in ("windows","automatic","incidents"):
                db.execute("DELETE FROM "+tab+" WHERE mark=?",(ts,))
    async def generate(j,mode,mark,hours):
        path=folder/("bb4-"+j.ident+".zip")
        try:
            j.phase="Завершение записи очереди"
            if mark is None and not j.span:
                end=time.time()
                j.span=[end-hours*3600,end]
            synced=await rec.flush(j.stop)
            j.check()
            if not synced:
                raise RecordingFirst("Очередь записи не успела освободиться. Повторите выгрузку позже")
            meta=await asyncio.to_thread(assemble,path,store,mark,hours,j)
            j.diagnosis=meta.get("diagnosis") if mode=="audit" else None
            if not meta["events"]:raise ValueError("Период не содержит записей")
            if not j.files:j.bytes=path.stat().st_size
            if j.report:j.bytes+=j.report["bytes"]
            j.check()
            detail=f" · {meta['events']} записей"
            issues=[]
            if meta["missing_start"] or meta["missing_end"]:issues.append("неполные границы")
            if meta["loss"]:issues.append("потеряно при записи "+str(meta["loss"]))
            if meta["interruptions"]:issues.append("разрывы или перезапуски "+str(meta["interruptions"]))
            continuity = meta.get("continuity",meta)
            if continuity.get("sequence_jumps"):issues.append("скачки seq "+str(continuity["sequence_jumps"]))
            if continuity.get("boot_changes"):issues.append("смены запуска "+str(continuity["boot_changes"]))
            if meta.get("missing_context") or meta.get("initial_snapshot",1) is None:issues.append("нет начального снимка")
            if meta.get("legacy_events"):issues.append("есть старые записи")
            if meta.get("limited"):issues.append("есть ограничения анализа")
            j.quality="limited" if issues else "full"
            if issues:detail+=" · "+", ".join(issues)
            if mode=="github":
                with zipfile.ZipFile(path) as z:
                    manifest=z.read("index.json")
                if meta["profile"]!="github-filtered":raise ValueError()
                j.digest=hashlib.sha256(manifest).hexdigest()
                j.bytes=sum(x["bytes"] for x in meta["parts"])+len(manifest)
                j.package=path
                j.detail=detail
                j.phase="Проверьте пакет"+detail
                j.ready=True
            else:
                j.download=folder/j.files[2]["file"] if j.files else path
                j.phase="Готово к скачиванию"+detail
        except Cancelled:
            j.phase="Отменено"
        except PublishError as exc:
            j.phase=str(exc)
        except (ClientError,TimeoutError):
            j.phase="Нет ответа GitHub. Проверьте сеть и наличие записи в репозитории."
        except sqlite3.Error:
            j.phase="Отменено" if j.stop.is_set() else j.failure or "Ошибка чтения SQLite"
        except RecordingFirst as exc:
            j.phase=str(exc)
        except OSError:
            j.phase="Недостаточно места или ошибка записи файла"
        except ValueError as exc:
            j.phase=str(exc) if str(exc).startswith(("Эпизод","Контрольная","Изменился","Период","Лимит ZIP")) else "Ошибка формата данных"
        except Exception as exc:
            j.phase="Ошибка формирования · "+type(exc).__name__
        finally:
            j.active=False
            j.finished=time.monotonic()
            if j.download or j.ready:
                j.expires=time.time()+86400
                if j.download and not j.files:j.completed=1
            else:
                j.quality="" if j.phase=="Отменено" else "error"
                j.completed=j.bytes=0
                j.files=[]
                discard(j)

    async def publish(j):
        try:
            j.check()
            j.link=await send(export,j.package,j)
            j.phase="Отправлено в GitHub"+j.detail
        except Cancelled:
            j.phase="Отменено"
        except PublishError as exc:
            j.phase=str(exc)
        except Exception:
            j.phase="Публикация не подтверждена. Проверьте репозиторий перед повтором."
        finally:
            j.active=False
            j.finished=time.monotonic()
            if not j.link:j.quality="" if j.phase=="Отменено" else "error"
            discard(j)
            j.package=None
    lock=asyncio.Lock()
    async def action(req):
        async with lock:
            return await change(req)
    async def change(req):
        nonlocal task,job
        form=await req.post()
        cmd=form.get("action")
        expire()
        if cmd=="recent_messages":
            try:
                items=await rec.bridge.recent(form.get("address"),os.environ.get("SUPERVISOR_TOKEN"),
                                              "ws://supervisor/core/websocket")
            except RuntimeError:
                raise web.HTTPConflict(text="Подождите 10 секунд перед повтором.")
            except (ValueError,TimeoutError,ClientError,OSError,TypeError,AttributeError,RecursionError):
                raise web.HTTPConflict(text="История недоступна. Проверьте снимок реестра, MQTT и доступ к API HA.")
            return web.json_response({"items":items})
        if cmd=="monitor_device":
            try:
                rec.bridge.monitor_device(form.get("address"), int(form.get("minutes","-1")))
            except (TypeError,ValueError,RuntimeError):
                raise web.HTTPConflict(text="Проверьте реестр моста, выбранное устройство и состояние запроса карты.")
            return web.json_response({"ok":True})
        if cmd=="diagnostic_setting":
            key=form.get("key")
            value=form.get("value")
            if not isinstance(key,str) or not isinstance(value,str):
                raise web.HTTPBadRequest(text="Не указаны параметр и значение.")
            if key in ("trace_capture","z2m_nodes","z2m_inventory","auto_diagnostics"):
                if value not in ("true","false"):
                    raise web.HTTPBadRequest(text="Недопустимое положение переключателя.")
                value=value=="true"
            if (job and job.active and job.mode in ("audit","report")):
                raise web.HTTPConflict(text="Дождитесь окончания подготовки аудита.")
            try:
                config=rec.preferences.save(rec,form.get("revision"),key,value)
            except ValueError as exc:
                raise web.HTTPBadRequest(text=str(exc))
            except RuntimeError as exc:
                raise web.HTTPConflict(text=str(exc))
            except OSError:
                raise web.HTTPConflict(text="Не удалось записать настройки. Проверьте свободное место.")
            return web.json_response(config)
        if cmd=="observe":
            if form.get("cancel")=="yes":
                rec.goal.data={}
            elif rec.goal.update(time.time()).get("state") in ("waiting","running","tail"):
                raise web.HTTPConflict(text="Уже идёт наблюдение")
            elif rec.failed or not rec.online:
                raise web.HTTPConflict(text="Запись недоступна")
            else:
                try:
                    rec.goal.set(form.get("uid"),form.get("kind"),int(form.get("hours","")),time.time())
                except (TypeError,ValueError):
                    raise web.HTTPBadRequest(text="Проверьте entity_id, событие и срок")
            return web.json_response({"ok":True})
        if cmd=="z2m_prepare":
            try:
                return web.json_response(rec.bridge.prepare())
            except RuntimeError:
                raise web.HTTPConflict(text="Запрос недоступен. Проверьте подключение, запись и время ожидания.")
        if cmd=="z2m_request":
            if form.get("confirm")!="accept_network_delay":
                raise web.HTTPBadRequest(text="Требуется подтверждение риска задержек в сети Zigbee.")
            try:
                await rec.bridge.request_map(form.get("nonce"))
            except (RuntimeError,OSError):
                raise web.HTTPConflict(text="Подтверждение устарело или отправка не подтверждена. Проверьте статус карты.")
            return web.json_response({"ok":True})
        if cmd=="z2m_settings":
            base=form.get("base","").strip()
            if "base" not in form or (base and form.get("confirm")!="listen"):
                raise web.HTTPBadRequest(text="Подтвердите чтение данных Zigbee2MQTT.")
            try:
                rec.bridge.configure(base)
            except ValueError:
                raise web.HTTPBadRequest(text="Укажите базовую тему без /bridge, пробелов, + или #.")
            except OSError:
                raise web.HTTPConflict(text="Не удалось сохранить параметры Zigbee2MQTT.")
            except RuntimeError:
                raise web.HTTPConflict(text="Дождитесь окончания запроса карты.")
            return web.json_response({"ok":True})
        if cmd in ("radio_settings","radio_scan"):
            if cmd=="radio_settings":
                try:
                    interval=int(form["interval"])
                    if interval and form.get("confirm")!="active":
                        raise ValueError()
                    if interval and not rec.radio.entry:
                        raise web.HTTPConflict(text="Для замеров нужна одна загруженная интеграция ZHA.")
                    rec.radio.configure(interval,int(form["channel"]),form["width"])
                except (KeyError,ValueError):
                    raise web.HTTPBadRequest(text="Проверьте канал, ширину и согласие на замеры.")
                except (RuntimeError,OSError):
                    raise web.HTTPConflict(text="Не удалось сохранить параметры. Проверьте запись и дождитесь завершения замера.")
            elif form.get("confirm")!="active" or not rec.radio.request():
                raise web.HTTPConflict(text="Замер недоступен. Проверьте ZHA и состояние записи.")
            return web.json_response({"ok":True})
        if cmd=="discard":
            if not job or job.active or not job.download or form.get("ident")!=job.ident:
                raise web.HTTPConflict(text="Выгрузка уже удалена или изменилась")
            release(job,"Выгрузка удалена")
            return web.json_response({"ok":True})
        if cmd=="clear":
            if not opts.get("settings_unlocked") or form.get("confirm")!="УДАЛИТЬ" or export.locked() or rec.pending or rec.radio.busy or rec.radio.pending:
                raise web.HTTPForbidden(text="Проверьте подтверждение и завершите выгрузку")
            if await asyncio.to_thread(marks):
                raise web.HTTPConflict(text="Сначала снимите защиту со всех меток")
            if not await rec.flush():
                raise web.HTTPConflict(text="Дождитесь восстановления записи")
            cutoff=time.time()
            def clear():
                with closing(sqlite3.connect(store.path,timeout=12)) as db,db:
                    db.execute("BEGIN IMMEDIATE")
                    if db.execute("SELECT 1 FROM windows").fetchone():raise ValueError()
                    for table in ("events","baseline","versions","capture_times","anchors","counters","size_samples"):
                        db.execute("DELETE FROM "+table)
            try:
                await asyncio.to_thread(clear)
            except (ValueError,sqlite3.Error):
                raise web.HTTPConflict(text="Очистка базы отменена. Проверьте свободное место и метки.")
            if job and job.download:discard(job)
            job=None
            rec.checkpoint=None
            rec.radio.last=rec.radio.previous=None
            rec.bridge.maps.clear()
            rec.goal.data={}
            rec.emit("history_cleared",dict(at=cutoff))
        elif cmd=="mark":
            if rec.failed or rec.pending:
                raise web.HTTPServiceUnavailable(text="Запись недоступна")
            uid=secrets.token_hex(8)
            future=rec.pending[uid]=asyncio.get_running_loop().create_future()
            if not rec.emit("manual_mark",dict(id=uid)):
                rec.pending.pop(uid,None)
                raise web.HTTPServiceUnavailable(text="Очередь заполнена")
            try:
                if not await asyncio.wait_for(future,12):
                    raise web.HTTPServiceUnavailable(text="Не удалось зафиксировать")
            except TimeoutError:
                raise web.HTTPGatewayTimeout(text="Проверьте список меток")
        elif cmd in ("cancel","publish"):
            if not job or form.get("ident")!=job.ident:
                raise web.HTTPConflict(text="Пакет изменился. Обновите страницу.")
            if cmd=="publish":
                if job.active or not job.ready or job.mode!="github" or form.get("confirm")!=job.digest or form.get("repo")!=job.repo:
                    raise web.HTTPConflict(text="Проверьте состав и подтвердите отправку заново")
                job.approved=job.active=True
                job.expires=job.finished=None
                job.started=time.monotonic()
                job.done=job.total=job.high=0
                job.ready=False
                job.phase="Проверка репозитория"
                task=asyncio.create_task(publish(job))
            elif job.ready:
                release(job,"Отменено")
            elif job.active and not job.committing:
                job.stop.set()
            else:raise web.HTTPConflict(text="Отмена уже недоступна")
        elif job and (job.active or job.ready):
            raise web.HTTPConflict(text="Завершите или отмените текущую выгрузку")
        else:
            try:
                ts=float(form["mark"]) if form.get("mark") else None
                hours=int(form.get("hours","1"))
                minutes=int(form["minutes"]) if "minutes" in form else None
                if minutes is not None and (minutes not in (5,10,15,30) or any(
                        field in form for field in ("hours","mark","start","end"))):
                    raise ValueError()
                limit=int(form.get("limit","50")) if cmd in ("local","audit") else 0
                if limit not in (0,25,50,100,200):raise ValueError()
                span=[float(form["start"]),float(form["end"])] if hours==0 and ts is None else None
            except (ValueError,KeyError):
                raise web.HTTPBadRequest(text="Выберите период")
            if ts is not None and not any(ts==x[0] for x in await asyncio.to_thread(marks)):
                raise web.HTTPNotFound(text="Метка не найдена")
            if cmd=="delete" and ts is not None and form.get("confirm")=="delete":
                await asyncio.to_thread(delete,ts)
            elif cmd in ("local","audit","github","report") and hours in (0,1,12,24,72):
                if cmd in ("local","audit","report") and form.get("confirm")!=cmd:
                    raise web.HTTPBadRequest(text="Подтвердите предупреждение о конфиденциальности")
                if cmd=="github" and (export.busy or not export.saved()):
                    raise web.HTTPConflict(text="GitHub не настроен")
                if job and job.download:discard(job)
                if minutes is not None:
                    end=time.time()
                    span=[end-minutes*60,end]
                job=Job(cmd,span,export.repo,rec)
                job.limit=limit
                task=asyncio.create_task(generate(job,cmd,ts,hours))
            else:raise web.HTTPBadRequest(text="Проверьте параметры")
        if req.headers.get("Accept")=="application/json":
            return web.json_response({"ok":True,"ident":job.ident if job else None})
        raise web.HTTPSeeOther(location="./")
    def selected(req):
        expire()
        if (not job or job.active or not job.download or job.mode not in ("local","audit","report")
                or job.ident!=req.match_info["ident"]):
            raise web.HTTPNotFound()
        name=req.match_info.get("name")
        if name:
            if not any(item["file"]==name for item in job.files) and not (job.report and job.report["file"]==name):
                raise web.HTTPNotFound()
            return job,folder/name,name
        if job.mode=="report":
            return job,job.download,"REPORT.zip"
        if job.mode=="audit" and not job.files:
            return job,job.download,"AUDIT.zip"
        return job,job.download,job.download.name if job.files else f"blackbox-{job.mode}-{job.ident}.zip"
    async def download(req):
        _,path,name=selected(req)
        return web.FileResponse(path,headers={"Content-Disposition":f"attachment; filename={name}"})
    transfer_lock=asyncio.Lock()
    async def transfer(req):
        j,path,name=selected(req)
        if transfer_lock.locked():
            raise web.HTTPTooManyRequests(headers={"Retry-After":"1"})
        async with transfer_lock:
            try:
                offset=int(req.query.get("offset","0"))
                limit=int(req.query.get("limit","12288"))
                result=await asyncio.to_thread(transfer_part,j,path,name,offset,limit,
                                               req.query.get("meta")=="1")
            except ValueError:
                raise web.HTTPBadRequest(text="Проверьте смещение и размер блока.")
            except OSError:
                raise web.HTTPGone(text="Выгрузка больше недоступна.")
            if selected(req)!=(j,path,name) or req.query.get("sha256",result["sha256"])!=result["sha256"]:
                raise web.HTTPConflict(text="Файл изменился.")
            return web.json_response(result)
    async def status(req):
        expire()
        s=rec.stats
        recording="Ошибка записи" if rec.failed else ("Запись идёт" if rec.online else "Нет связи с HA")
        # A small response for mobile polling. Never include private findings here.
        if req.query.get("view")=="compact":
            data=dict(status=recording,now=time.time(),oldest=s.get("oldest"),active=False,ident=None)
            if job and job.mode in ("audit","report") and not job.files:
                data.update(ident=job.ident,mode=job.mode,active=job.active,interval=job.interval,
                            phase=job.pressure if job.active and job.pressure else job.phase,
                            percent=job.percent(),quality=job.quality,cancelling=job.stop.is_set(),
                            download="./download/"+job.ident if job.download and not job.active else None)
            return web.json_response(data)
        age=max(0,time.time()-s["oldest"])/3600 if s.get("oldest") else 0
        checkpoint=rec.checkpoint
        details=checkpoint[1] if checkpoint else {}
        sources=details.get("sources",[])
        missing=details.get("unavailable",{})
        stale = s.get("counters_stale",False)
        elapsed=int(max(0,time.monotonic()-rec.observing_since)) if rec.online and rec.observing_since and not rec.failed else None
        health=dict(disk_guard=bool(opts.get("disk_guard",True)),traces=rec.traces.status,observation_seconds=elapsed,
            cap=store.cap//1048576,reserve=store.reserve,auto=store.auto_cap,radio=rec.radio.status(),
            z2m=rec.bridge.status(),metrics_error=s.get("metrics_error",False),counters_stale=stale,
            available=s.get("free",0)>store.reserve+64,queue=rec.q.qsize(),
            commit=rec.committed,events=rec.saved,error=rec.error,
            snapshot=checkpoint[0] if checkpoint else None,online=rec.online,
            modules=details.get("modules",[]),unlocked=bool(opts.get("settings_unlocked")),github=bool(opts.get("github_enabled")),
            config=Path("/config/configuration.yaml").is_file() and "yaml" in sources,
            sources=len(sources),states="states" in sources,missing=sorted(missing),
            percent=s.get("percent",0),daily=s.get("daily",0),storage=s.get("storage",{}))
        return web.json_response(dict(health=health,preferences=rec.preferences.public(),observation=rec.goal.update(time.time()),status=recording,
            diagnosis=job.diagnosis if job and job.download else None,depth=f"{age:.2f} ч",size=f"{s.get('mib',0)} МиБ",free=f"{s.get('free',0)} МиБ",
            lost=None if stale else s.get("lost",0)+max(0,rec.lost-rec.reported),
            evicted=None if stale else s.get("evicted",0),
            cleanup_pending=bool(retry),
            phase=("Отмена выполняется…" if job.active and job.stop.is_set() else
                   job.pressure if job.active and job.pressure else job.phase) if job else "Нет активной выгрузки",
            percent=job.percent() if job else 0,completed=job.completed if job else 0,
            elapsed=int((job.finished or time.monotonic())-job.started) if job else 0,
            remaining=max(0,int(job.expires-time.time())) if job and job.expires else None,
            quality=job.quality if job else "",cancelling=bool(job and job.active and job.stop.is_set()),
            active=bool(job and job.active),
            mode=job.mode if job else "",interval=job.interval if job else None,
            ready=bool(job and job.ready),ident=job.ident if job else "",
            digest=job.digest if job and job.ready else "",repo=export.repo,saved=bool(export.saved()),
            bytes=(job.bytes+(getattr(job,"writing",0) if job.active and not job.approved else 0)) if job else 0,
            done=job.done if job else 0,total=job.total if job else 0,committing=bool(job and job.committing),
            files=job.files if job and job.download else [],
            report=job.report if job and job.download else None,
            transfer="./transfer/"+job.ident if job and job.download else "",
            download="./download/"+job.ident if job and job.download else "",link=job.link if job else ""))
    overview_lock=asyncio.Lock()
    async def overview(req):
        try:
            start,end=float(req.query["start"]),float(req.query["end"])
        except (ValueError, KeyError):
            raise web.HTTPBadRequest(text="Укажите начало и конец периода.")
        if not 0 < start < end <= time.time()+1 or end-start > 72*3600+0.001:
            raise web.HTTPBadRequest(text="Период должен быть в прошлом и не длиннее 72 часов.")
        def loaded():
            return rec.stop or rec.q.qsize()>=max(1,rec.q.maxsize//10) or bool(job and job.active)
        if loaded() or overview_lock.locked():
            raise web.HTTPServiceUnavailable(text="Идёт запись или выгрузка. Повторите проверку позже.")
        async with overview_lock:
            try:
                data=await asyncio.to_thread(owner_view,store,start,end,loaded)
                return web.json_response(data)
            except (TimeoutError, sqlite3.Error):
                raise web.HTTPServiceUnavailable(text="Проверка приостановлена. Попробуйте меньший период.")
            except (ValueError, TypeError, KeyError, AttributeError, OSError):
                raise web.HTTPServiceUnavailable(text="Снимок пока недоступен. Повторите проверку позже.")
    app.router.add_get("/overview",overview)
    async def index(req):
        view="advanced.html" if req.query.get("view")=="advanced" else "ui.html"
        body=Path(__file__).with_name(view).read_text(encoding="utf8")
        body=body.replace("@TOKEN@",csrf)
        return web.Response(text=body,content_type="text/html")
    async def windows(req):
        return web.json_response(await asyncio.to_thread(marks))
    async def diagnosis_view(req):
        expire()
        if req.query.get("view")=="report":
            if not (job and not job.active and job.download and job.report_details and
                    job.mode=="audit" and req.query.get("ident")==job.ident):
                raise web.HTTPNotFound()
            return web.json_response(job.report_details)
        if (not job or job.active or not job.download or job.mode!="audit" or not job.diagnosis
                or not job.local_findings or req.query.get("ident")!=job.ident):
            raise web.HTTPNotFound()
        return web.json_response(job.local_findings,headers={"Cache-Control":"no-store"})
    choices_lock=asyncio.Lock()
    async def diagnostic_entities(req):
        if choices_lock.locked():
            raise web.HTTPConflict(text="Обновление списка уже выполняется.")
        async with choices_lock:
            try:
                data=await asyncio.to_thread(choices,store,rec.bridge.base)
            except (ValueError,TypeError,sqlite3.Error,OSError):
                raise web.HTTPServiceUnavailable(text="Снимок недоступен. Можно указать ID вручную.")
        return web.json_response(data)
    app.router.add_get("/diagnostic-entities",diagnostic_entities)
    app.router.add_get("/diagnosis",diagnosis_view)
    app.router.add_get("/marks",windows)
    history_lock=asyncio.Lock()
    async def paths(req):
        target,via=req.query.get("target"),req.query.get("via")
        if target and (target==via or len(target)>64 or len(via or "")>64):
            raise web.HTTPBadRequest(text="Выберите два разных устройства.")
        if history_lock.locked():
            raise web.HTTPConflict(text="Чтение уже выполняется.")
        async with history_lock:
            try:
                data=await asyncio.to_thread(history,store,target,via,int(req.query.get("hours",12)))
            except (ValueError,TypeError):
                raise web.HTTPBadRequest(text="Проверьте параметры запроса.")
            return web.json_response(data)
    app.router.add_get("/radio/paths",paths)
    async def topology(req):
        target=req.query.get("target") or None
        origin=req.query.get("source","zha")
        reverse=req.query.get("reverse","0")
        hours=req.query.get("hours","12")
        if (origin not in ("zha","z2m") or hours not in ("1","3","12","24","72")
                or reverse not in ("0","1") or len(target or "")>128):
            raise web.HTTPBadRequest(text="Проверьте параметры карты.")
        if history_lock.locked():
            raise web.HTTPConflict(text="Дождитесь окончания чтения истории.")
        def loaded():
            return rec.failed or rec.stop or rec.q.qsize()>=rec.q.maxsize//10 or rec.radio.paused()
        async with history_lock:
            try:
                if origin=="zha":
                    data=await asyncio.to_thread(zha_map,store,target,reverse=="1",int(hours),loaded)
                else:
                    maps=rec.bridge.maps_since(time.time()-3600*int(hours))
                    data=await asyncio.to_thread(build_view,maps,target,reverse=="1",loaded)
            except (ValueError,TypeError,KeyError,AttributeError):
                raise web.HTTPBadRequest(text="Устройство или снимок недоступны. Обновите карту.")
            return web.json_response(data)
    app.router.add_get("/radio/map",topology)
    async def map_script(req):
        return web.Response(body=Path(__file__).with_name("mesh.js").read_bytes(),
                            content_type="application/javascript")
    app.router.add_get("/radio/map.js",map_script)
    async def shutdown(app):
        if job and job.active:
            job.stop.set()
            await asyncio.gather(task,return_exceptions=True)
        clean()
    app.cleanup_ctx.append(janitor)
    app.on_cleanup.append(shutdown)
    app.router.add_get("/",index)
    app.router.add_get("/status",status)
    app.router.add_post("/action",action)
    app.router.add_get("/download/{ident}",download)
    app.router.add_get("/download/{ident}/{name}",download)
    app.router.add_get("/transfer/{ident}",transfer,allow_head=False)
    app.router.add_get("/transfer/{ident}/{name}",transfer,allow_head=False)
    return app
