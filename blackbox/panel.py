import asyncio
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
    from .archive import assemble,read
    from .github_export import Export,send,PublishError
else:
    from archive import assemble,read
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
        self.limit=0
        self.ident=secrets.token_hex(12)
        self.rec=rec
        self.started=time.monotonic()
        self.finished=self.expires=None
        self.completed=0
        self.quality=""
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
            if not meta["events"]:raise ValueError("Период не содержит записей")
            if not j.files:j.bytes=path.stat().st_size
            j.check()
            detail=f" · {meta['events']} записей"
            issues=[]
            if meta["missing_start"] or meta["missing_end"]:issues.append("неполные границы")
            if meta["loss"]:issues.append("потеряно при записи "+str(meta["loss"]))
            if meta["interruptions"]:issues.append("разрывы или перезапуски "+str(meta["interruptions"]))
            if meta.get("missing_context") or meta.get("initial_snapshot",1) is None:issues.append("нет начального снимка")
            if meta.get("legacy_events"):issues.append("есть старые записи")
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
        if cmd=="discard":
            if not job or job.active or not job.download or form.get("ident")!=job.ident:
                raise web.HTTPConflict(text="Выгрузка уже удалена или изменилась")
            release(job,"Выгрузка удалена")
            return web.json_response({"ok":True})
        if cmd=="clear":
            if not opts.get("settings_unlocked") or form.get("confirm")!="УДАЛИТЬ" or export.locked() or rec.pending:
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
            elif cmd in ("local","audit","github") and hours in (0,1,12,24,72):
                if cmd in ("local","audit") and form.get("confirm")!=cmd:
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
            return web.json_response({"ok":True})
        raise web.HTTPSeeOther(location="./")
    async def download(req):
        expire()
        if not job or not job.download or job.ident!=req.match_info["ident"]:
            raise web.HTTPNotFound()
        name=req.match_info.get("name")
        if name:
            if not any(item["file"]==name for item in job.files):raise web.HTTPNotFound()
            return web.FileResponse(folder/name,headers={"Content-Disposition":f"attachment; filename={name}"})
        return web.FileResponse(job.download,headers={"Content-Disposition":f"attachment; filename=blackbox-{job.mode}-{job.ident}.zip"})
    async def status(req):
        expire()
        s=rec.stats
        age=max(0,time.time()-s["oldest"])/3600 if s.get("oldest") else 0
        checkpoint=rec.checkpoint
        details=checkpoint[1] if checkpoint else {}
        sources=details.get("sources",[])
        missing=details.get("unavailable",{})
        health=dict(cap=store.cap//1048576,reserve=store.reserve,auto=store.auto_cap,
            available=s.get("free",0)>store.reserve+64,queue=rec.q.qsize(),
            commit=rec.committed,events=rec.saved,error=rec.error,
            snapshot=checkpoint[0] if checkpoint else None,online=rec.online,
            modules=details.get("modules",[]),unlocked=bool(opts.get("settings_unlocked")),github=bool(opts.get("github_enabled")),
            config=Path("/config/configuration.yaml").is_file() and "yaml" in sources,
            sources=len(sources),states="states" in sources,missing=sorted(missing),
            percent=s.get("percent",0),daily=s.get("daily",0),storage=s.get("storage",{}))
        return web.json_response(dict(health=health,status="Ошибка записи" if rec.failed else ("Запись идёт" if rec.online else "Нет связи с HA"),
            depth=f"{age:.2f} ч",size=f"{s.get('mib',0)} МиБ",free=f"{s.get('free',0)} МиБ",
            lost=s.get("lost",0)+max(0,rec.lost-rec.reported),evicted=s.get("evicted",0),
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
            download="./download/"+job.ident if job and job.download else "",link=job.link if job else ""))
    async def index(req):
        body=Path(__file__).with_name("ui.html").read_text(encoding="utf8")
        settings='<a href="./credential">Настроить GitHub</a>' if opts.get("settings_unlocked") else "Для привязки в конфигурации приложения включите «Разрешить ручную отправку в GitHub» и временно «Открыть настройки». Сохраните изменения и откройте панель снова."
        body=body.replace("@TOKEN@",csrf).replace("@SETTINGS@",settings)
        return web.Response(text=body,content_type="text/html")
    async def windows(req):
        return web.json_response(await asyncio.to_thread(marks))
    app.router.add_get("/marks",windows)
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
    return app
