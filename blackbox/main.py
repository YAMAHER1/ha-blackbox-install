import asyncio
if __package__:
    from .observation import Goal
    from .preferences import Preferences
else:
    from observation import Goal
    from preferences import Preferences
import json
import os
import re
import secrets
import shutil
import sqlite3
import time
from pathlib import Path
from aiohttp import ClientSession, web
import zlib
if __package__:
    from .ha_traces import TraceSampler
    from .capture import event,watch,WATCH
    from .radio import Radio
    from .z2m import Bridge
else:
    from ha_traces import TraceSampler
    from capture import event,watch,WATCH
    from radio import Radio
    from z2m import Bridge
MIB=1024**2
TTL=72*3600
URL="ws://supervisor/core/websocket"
TYPES=(None,)

def save(db,ts,observation):
    snapshots,times,missing=observation
    for src,payload in snapshots.items():
        prev=db.execute("SELECT payload FROM versions WHERE source=? ORDER BY id DESC LIMIT 1",(src,)).fetchone()
        compressed=b"BB4"+zlib.compress(payload,1)
        if not prev or prev[0]!=compressed:
            db.execute("INSERT INTO versions(observed,source,payload) VALUES(?,?,?)",(times.get(src,ts),src,compressed))
        db.execute("INSERT OR REPLACE INTO capture_times VALUES(?,?)",(src,times.get(src,ts)))
    return dict(format=4,sources=sorted(snapshots),observed=times,unavailable=missing,modules=json.loads(snapshots.get("coverage",b"[]")))

class Store:
    def __init__(self, path, cap, reserve, auto=False, options=None):
        self.extended=options is not None
        self.options=options or {}
        self.site=None
        if self.extended:
            try:
                marker=path.with_name("installation-id")
                if not marker.exists():
                    with marker.open("x",encoding="ascii") as f:
                        f.write(secrets.token_hex(16))
                site=marker.read_text(encoding="ascii")
                if re.fullmatch("[a-f0-9]{32}",site):
                    self.site=site
            except (OSError,ValueError):
                pass
        self.before=900
        self.after=900

        self.started=time.monotonic()
        self.start_bytes=path.stat().st_size if path.exists() else 0
        self.last_ms=0
        self.last_pulse=0
        self.peak=0

        self.auto_cap=not cap
        disk=shutil.disk_usage(path.parent)
        if self.options.get("disk_guard",True):
            # Preserve the existing reserve on manual installations.
            floor=2048 if self.auto_cap else 12288
            reserve=max(reserve,floor,(disk.total*15//100+MIB-1)//MIB)
        if self.auto_cap:
            # Leave half of the headroom for HA, exports and WAL.
            available=(disk.free+self.start_bytes)//MIB-reserve
            cap=max(128,min(32768,available//2),self.start_bytes//MIB+64)
        self.path, self.reserve = path, reserve
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA wal_autocheckpoint=256")
        self.db.execute("PRAGMA journal_size_limit=4194304")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,
          received REAL, boot TEXT, kind TEXT, body TEXT);
        CREATE INDEX IF NOT EXISTS bytime ON events(received);
        CREATE TABLE IF NOT EXISTS versions(id INTEGER PRIMARY KEY AUTOINCREMENT,observed REAL,source TEXT,payload BLOB);
        CREATE INDEX IF NOT EXISTS bysource ON versions(source,id);
        CREATE TABLE IF NOT EXISTS meta(key BLOB);
        CREATE TABLE IF NOT EXISTS incidents(mark REAL PRIMARY KEY, expires REAL);
        CREATE TABLE IF NOT EXISTS automatic(mark REAL PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS windows(mark REAL PRIMARY KEY,start REAL,finish REAL);
        INSERT OR IGNORE INTO windows SELECT mark,mark-1800,mark+900 FROM incidents;
        CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY,n INTEGER);
        CREATE TABLE IF NOT EXISTS anchors(boundary REAL PRIMARY KEY,observed REAL,payload BLOB);
        CREATE TABLE IF NOT EXISTS capture_times(source TEXT PRIMARY KEY, observed REAL);
        CREATE TABLE IF NOT EXISTS baseline(uid TEXT PRIMARY KEY,seq INTEGER,received REAL,body TEXT);

        """)
        with self.db:
            self.db.execute("DELETE FROM incidents WHERE expires<=?",(time.time(),))
            self.db.execute("DELETE FROM windows WHERE mark NOT IN (SELECT mark FROM incidents)")
            self.db.execute("UPDATE incidents SET expires=253402300799 WHERE expires<253402300799")
        if not self.db.execute("SELECT 1 FROM meta").fetchone():
            self.db.execute("INSERT INTO meta VALUES(?)",(secrets.token_bytes(32),))
            self.db.commit()
        self.key = self.db.execute("SELECT key FROM meta").fetchone()[0]
        self.boot = secrets.token_hex(8)
        self.last = self.db.execute("SELECT received FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        self.last = self.last[0] if self.last else None
        self.cap = max(cap,128)*MIB
        page = self.db.execute("PRAGMA page_size").fetchone()[0]
        self.db.execute(f"PRAGMA max_page_count={(self.cap-16*MIB)//page}")
        self.next_clean = 0
        self.storage = {}
        self.metrics_error = False
        self.last_stats = {}
        self.next_sample = self.next_stats = 0
        self.db.execute("CREATE TABLE IF NOT EXISTS size_samples(ts INTEGER PRIMARY KEY, used INTEGER)")
        self.page = page
        self.evicted = 0

    def write(self, batch, now):
        tick=time.monotonic()
        disk=shutil.disk_usage(self.path.parent)
        free=disk.free
        if self.extended and self.options.get("disk_guard",True):
            self.reserve=max(self.reserve,2048 if self.auto_cap else 12288,(disk.total*15//100+MIB-1)//MIB)
        wal=self.path.with_name(self.path.name+"-wal")
        walbytes=wal.stat().st_size if wal.exists() else 0
        if free < self.reserve*MIB:
            raise OSError("reserve")
        db = self.db
        protected = """NOT EXISTS (SELECT 1 FROM windows
            WHERE events.received BETWEEN start AND finish)"""
        with db:
            for i,(ts,kind,data) in enumerate(batch):
                if kind=="manual_mark" and "id" in data:
                    if __package__:
                        from .archive import initial
                    else:
                        from archive import initial
                    stamp,states=initial(db,ts-900)
                    if states is not None:
                        db.execute("INSERT OR REPLACE INTO anchors VALUES(?,?,?)",(ts-900,stamp,b"BB4"+zlib.compress(json.dumps(states,ensure_ascii=False).encode(),1)))
                    db.execute("INSERT INTO incidents VALUES(?,?)",(ts,253402300799))
                    db.execute("INSERT INTO windows VALUES(?,?,?)",(ts,ts-900,ts+900))
                elif kind=="checkpoint" and isinstance(data,tuple):
                    batch[i]=(ts,kind,save(db,ts,data))
            removed=0
            if now>=self.next_clean:
                db.execute("DELETE FROM anchors WHERE boundary NOT IN (SELECT start FROM windows)")
                db.execute("CREATE TEMP TABLE IF NOT EXISTS expired(seq INTEGER PRIMARY KEY)")
                db.execute("DELETE FROM expired")
                db.execute(f"""INSERT INTO expired SELECT seq FROM events
                  WHERE received<? AND {protected} ORDER BY received LIMIT 10000""",(now-TTL,))
                db.execute("""INSERT INTO baseline SELECT json_extract(body,'$.data.entity_id'),seq,received,body
                        FROM events WHERE seq IN (SELECT seq FROM expired) AND kind='state_changed'
                        AND json_extract(body,'$.data.entity_id') IS NOT NULL ORDER BY seq
                        ON CONFLICT(uid) DO UPDATE SET seq=excluded.seq,received=excluded.received,body=excluded.body
                        WHERE excluded.seq>baseline.seq""")
                n=db.execute("DELETE FROM events WHERE seq IN (SELECT seq FROM expired)").rowcount
                db.execute("""DELETE FROM versions WHERE observed<? AND id NOT IN
                    (SELECT max(id) FROM versions WHERE observed<? GROUP BY source)
                    AND id NOT IN (SELECT max(v.id) FROM versions v JOIN windows w ON v.observed<=w.start GROUP BY v.source,w.mark)
                    AND NOT EXISTS (SELECT 1 FROM windows w WHERE observed BETWEEN w.start AND w.finish)""",(now-TTL,now-TTL))
                if n:
                    db.execute("INSERT INTO counters VALUES('expired',?) ON CONFLICT(name) DO UPDATE SET n=n+excluded.n",(n,))
                self.next_clean=now+(1 if n==10000 else 30)
            if batch and self.path.stat().st_size>=self.cap-24*MIB:
                used=(db.execute("PRAGMA page_count").fetchone()[0]-db.execute("PRAGMA freelist_count").fetchone()[0])*self.page
                if used>=self.cap-24*MIB:
                    removed=db.execute(f"""DELETE FROM events WHERE seq IN (SELECT seq FROM events
                        WHERE {protected} ORDER BY seq LIMIT 2000)""").rowcount
                    if not removed:
                        raise OSError("protected quota")
                    db.execute("INSERT INTO counters VALUES('evicted',?) ON CONFLICT(name) DO UPDATE SET n=n+excluded.n",(removed,))
            for _,kind,data in batch:
                if kind=="loss":
                    db.execute("INSERT INTO counters VALUES('lost',?) ON CONFLICT(name) DO UPDATE SET n=n+excluded.n",(data["count"],))
            db.executemany("INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)",
                           [(ts,self.boot,k,json.dumps(b,separators=(',',':'))) for ts,k,b in batch])
        self.evicted += removed
        # The transaction has committed. Telemetry must not make the writer
        # report this batch as lost or invalidate a confirmed manual mark.
        self.last_ms=round((time.monotonic()-tick)*1000,2)
        try:
            stats = self._post_commit(now, free, walbytes)
        except (OSError, sqlite3.Error, ValueError, TypeError, OverflowError):
            return dict(self.last_stats, metrics_error=True, counters_stale=True)
        self.last_stats = stats
        return stats

    def _post_commit(self, now, free, walbytes):
        db = self.db
        if now>=self.next_stats:
            try:
                self.measure(now,walbytes)
                self.metrics_error = False
            except (sqlite3.Error,OSError,ValueError,TypeError,OverflowError):
                self.storage={}
                self.metrics_error = True
                self.next_stats=now+60
        size=self.path.stat().st_size
        shm=self.path.with_name(self.path.name+"-shm")
        try:
            shared = shm.stat().st_size
        except FileNotFoundError:
            shared = 0
        used=size+walbytes+shared
        elapsed=time.monotonic()-self.started
        growth=max(0,size-self.start_bytes)/MIB*86400/elapsed if elapsed>=300 else 0
        pct=round(100*used/self.cap,1)
        return dict(storage=self.storage,metrics_error=self.metrics_error,counters_stale=False,
                    mib=round(used/MIB,2), free=free//MIB, wal=round(walbytes/MIB,2),
                    percent=pct,warning=max((v for v in (70,85,95) if pct>=v),default=0),
                    daily=round(growth,1),hours_left=round(max(0,self.cap-used)/MIB*24/growth,1) if growth else None,
                    write_ms=self.last_ms,evicted=db.execute("SELECT coalesce(sum(n),0) FROM counters WHERE name='evicted'").fetchone()[0],
                    lost=db.execute("SELECT coalesce(sum(n),0) FROM counters WHERE name='lost'").fetchone()[0],
                    oldest=db.execute("SELECT min(received) FROM events WHERE received>=?",(now-TTL,)).fetchone()[0])


    def measure(self, now, wal):
        db=self.db
        def scalar(sql,*args):
            return db.execute(sql,args).fetchone()[0]
        used=(scalar("PRAGMA page_count")-scalar("PRAGMA freelist_count"))*self.page
        if now>=self.next_sample:
            with db:
                db.execute("INSERT OR REPLACE INTO size_samples VALUES(?,?)",(int(now),used))
                db.execute("DELETE FROM size_samples WHERE ts<?",(now-87000,))
            self.next_sample=now+300
        def change(span):
            row=db.execute("SELECT used FROM size_samples WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1",
                           (now-span-600,now-span)).fetchone()
            return round((used-row[0])/MIB,2) if row else None
        windows=db.execute("SELECT start,finish FROM windows ORDER BY start").fetchall()
        protected=0
        boundary=None
        for start,end in windows:
            if boundary is not None and end<=boundary:continue
            if boundary is not None and start<=boundary:
                protected+=scalar("SELECT count(*) FROM events INDEXED BY bytime WHERE received>? AND received<=?",boundary,end)
            else:
                protected+=scalar("SELECT count(*) FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?",start,end)
            boundary=end
        expired=scalar("""SELECT count(*) FROM events INDEXED BY bytime WHERE received<?
            AND NOT EXISTS (SELECT 1 FROM windows WHERE events.received BETWEEN start AND finish)""",now-TTL)
        self.storage=dict(db=round(self.path.stat().st_size/MIB,2),used=round(used/MIB,2),
            wal=round(wal/MIB,2),hour=change(3600),day=change(86400),
            events=scalar("SELECT count(*) FROM events INDEXED BY bytime WHERE received>=?",now-3600),
            protected=protected,windows=len(windows),expired=expired,
            removed=scalar("SELECT coalesce(sum(n),0) FROM counters WHERE name='expired'"))
        self.next_stats=now+60


class Recorder:
    def __init__(self, store):
        self.store = store
        self.q = asyncio.Queue(5000)
        self._pending_loss = None
        self.saved = self.lost = self.reported = self.invalid = 0
        self.write_losses = 0
        self.online = self.failed = self.stop = False
        self.stats = {}

        self.next_pulse = 0
        self.pending = {}
        self.checkpoint=None
        self.committed=0
        self.committed_at=0
        self.error=""
        self.peak=0
        self.last_metrics=0
        self.goal=Goal()
        self.preferences=Preferences(store)
        self.radio=Radio(self)
        self.bridge=Bridge(self)
        self.traces=TraceSampler(self,getattr(store,"options",{}).get("trace_capture",True))
        self.connected_since=None
        self.observing_since=None
        self.emit("startup",dict(previous_commit=store.last))
    def _reject(self):
        self.lost += 1
        if self._pending_loss is None:
            self._pending_loss = (time.time(), "loss", {"count": 0})
        self._pending_loss[2]["count"] += 1

    def emit(self,kind,body):
        # Carry a gap with the first accepted event after it. This keeps
        # the boundary even while an earlier batch is being committed.
        row = (time.time(),kind,body)
        if self._pending_loss is not None:
            row += (self._pending_loss,)
        try:
            self.q.put_nowait(row)
            if self._pending_loss:
                self.goal.update(row[0],"loss")
            self._pending_loss = None
            if self.goal.data:
                self.goal.update(row[0],kind,body)
            self.peak=max(self.peak,self.q.qsize())
            return True
        except asyncio.QueueFull:
            self._reject()
            return False

    async def flush(self,stop=None):
        # Wait until every item already queued at this instant has committed.
        target=self.saved+self.q.qsize()+getattr(self,"inflight",0)
        loss_target, failures = self.lost, self.write_losses
        if self.failed:
            return False
        for _ in range(120):
            if self.failed or self.stop or (stop and stop.is_set()):return False
            if self.write_losses != failures:return False
            if self.saved>=target and self.reported>=loss_target:return True
            await asyncio.sleep(.1)
        return False

    def _service_rows(self):
        batch = []
        if self._pending_loss is not None:
            batch.append(self._pending_loss)
            self._pending_loss = None
        if not self.stop and time.monotonic() >= self.next_pulse:
            batch.append((time.time(),"heartbeat",dict(online=self.online)))
            self.next_pulse = time.monotonic()+30
        if self.store.extended and time.monotonic()>=self.last_metrics:
            metrics=dict(queue=self.q.qsize(),peak=self.peak,write_ms=self.store.last_ms,cpu_s=time.process_time(),
                mib=self.stats.get("mib",0),free_mib=self.stats.get("free",0),wal_mib=self.stats.get("wal",0))
            try:
                import resource
                metrics["load_1m"],metrics["load_5m"],_=os.getloadavg()
                metrics["rss_mib"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024
            except (ImportError,OSError,AttributeError):
                pass
            batch.append((time.time(),"diagnostics",dict(source="recorder",metrics=metrics)))
            self.last_metrics=time.monotonic()+60
            self.peak=0
        return batch

    async def writer(self):
        # Reserve a position after the current FIFO tail for up to three
        # service rows. Do not displace user events, even at capacity.
        markers = []
        gap = 0
        gap_at = None
        while True:
            if not self.stop and not markers and self.q.qsize()<500:
                await asyncio.sleep(1)
            if not markers:
                ahead = self.q.qsize()
                markers = self._service_rows()
            size = min(500, ahead)
            batch = []
            marked = 0
            if gap:
                batch.append((gap_at, "loss", {"count": gap}))
            for _ in range(size):
                row = self.q.get_nowait()
                if len(row) == 4:
                    batch.append(row[3])
                    marked += row[3][2]["count"]
                    row = row[:3]
                batch.append(row)
            self.inflight=size
            ahead -= size
            if not ahead:
                if markers and markers[0][1] == "loss":
                    marked += markers[0][2]["count"]
                batch.extend(markers)
                markers = []
            try:
                self.stats = await asyncio.to_thread(self.store.write,batch,time.time())
                self.saved += size
                self.inflight=0
                self.committed_at=time.time()
                self.error=""
                if batch:self.committed=batch[-1][0]
                if gap or marked:
                    self.observing_since=None
                self.reported += gap + marked
                gap, gap_at = 0, None
                self.failed = False
            except (OSError, sqlite3.Error,ValueError,TypeError) as err:
                self.inflight=0
                self.error={"reserve":"Недостаточно свободного места для резерва","protected quota":"Метки заняли лимит базы"}.get(str(err),"Ошибка записи базы")
                self.failed = True
                self.lost += size
                self.write_losses += size
                gap += size + marked
                if gap and gap_at is None:
                    gap_at = batch[0][0]
                if not self.stop:
                    await asyncio.sleep(4)
            for stamp,kind,body in batch:
                if not self.failed and kind in ("state_changed","z2m_device","loss","disconnected","startup","shutdown"):
                    self.bridge.auto.event(stamp,kind,body)
                if kind=="z2m_bridge" and not self.failed:
                    self.bridge.committed(stamp,body)
                if kind=="checkpoint" and not self.failed:
                    self.checkpoint=(stamp,body)
                    if (not self.observing_since and self.connected_since and stamp>=self.connected_since
                            and "states" in body.get("sources",())):
                        self.observing_since=time.monotonic()
                if kind=="manual_mark" and "id" in body:
                    future = self.pending.pop(body["id"],None)
                    if future and not future.done():
                        future.set_result(not self.failed)
            if self.stop and self.q.empty():
                # One final attempt if the last batch failed or the queue
                # overflowed during the write. Never loop on a full disk or
                # turn a failed mark into a success.
                remaining = self.lost - self.reported
                if remaining > 0:
                    now = time.time()
                    stamp = self._pending_loss[0] if self._pending_loss else now
                    row = (gap_at if gap_at is not None else stamp, "loss", {"count": remaining})
                    try:
                        self.stats = await asyncio.to_thread(self.store.write, [row], now)
                        self.reported += remaining
                    except (OSError, sqlite3.Error, ValueError, TypeError):
                        self.failed = True
                return

    async def connection(self, session, token, url):
        async with session.ws_connect(url,heartbeat=25,max_msg_size=64*MIB) as ws:
            async def receive():
                return await asyncio.wait_for(ws.receive_json(),30)
            if (await receive())["type"]!="auth_required":
                raise ValueError()
            await ws.send_json(dict(type="auth",access_token=token))
            if (await receive())["type"]!="auth_ok":
                raise ValueError()
            pending = set(range(1,len(TYPES)+1))
            devices={}
            for i,k in enumerate(TYPES,1):
                await ws.send_json(dict(id=i,type="subscribe_events"))
            deadline=time.monotonic()+30
            replies={}
            dirty=asyncio.Event()
            self.refresh_diagnostics=dirty
            worker=None
            try:
                while True:
                    if pending and time.monotonic()>deadline:
                        raise TimeoutError()
                    msg=await receive() if pending else await ws.receive_json()
                    if msg["type"]=="result" and msg["id"] in pending:
                        if not msg["success"] and TYPES[msg["id"]-1] not in WATCH:
                            raise ValueError()
                        if not msg["success"]:
                            self.emit("loss",dict(count=1))
                        pending.remove(msg["id"])
                        if not pending:
                            self.online=True
                            self.connected_since=time.time()
                            self.observing_since=None
                            self.emit("connected",{})
                            self.entry_stream=None
                            await ws.send_json(dict(id=90,type="config_entries/subscribe"))
                            worker=asyncio.create_task(watch(self,ws,replies,dirty,devices))
                            def finished(task):
                                if not task.cancelled() and task.exception() is not None:
                                    asyncio.create_task(ws.close())
                            worker.add_done_callback(finished)
                    elif msg.get("id")==90:
                        if msg["type"]=="result":
                            self.entry_stream=bool(msg.get("success"))
                        elif msg["type"]=="event":
                            events=msg.get("event")
                            for item in (events[:2048] if isinstance(events,list) else [events]):
                                if not isinstance(item,dict) or item.get("type") is None:
                                    continue
                                entry=item.get("entry")
                                if not isinstance(entry,dict) or not entry.get("entry_id"):
                                    continue
                                self.emit("integration_status", {k:entry[k] for k in ("entry_id","domain","state","disabled_by")
                                          if isinstance(entry.get(k),str) and len(entry[k])<=128})
                    elif msg["type"]=="result" and msg.get("id") in replies:
                        future=replies[msg["id"]]
                        if not future.done():
                            future.set_result(msg.get("result") if msg.get("success") else None)
                    elif msg["type"]=="event":
                        try:
                            kind,body=event(msg["event"])
                            data=msg["event"].get("data") or {}
                            if kind in WATCH or (kind=="call_service" and data.get("service")=="reload"):
                                dirty.set()
                            if kind=="entity_registry_updated":
                                old=data.get("old_entity_id")
                                obj=data.get("entity_id")
                                if old in devices and isinstance(obj,str):
                                    devices[obj]=devices.pop(old)
                                if data.get("action")=="remove":
                                    devices.pop(obj,None)
                            if kind=="state_changed":
                                obj=data.get("entity_id")
                                if self.radio.sensor and obj==self.radio.sensor:
                                    self.radio.sensor_report({"entity_id":obj,"state":(data.get("new_state") or {}).get("state")})
                                if isinstance(obj,str) and obj in devices:
                                    body["device"]=devices[obj]
                            if kind in {"checkpoint","loss","heartbeat","connected","disconnected","startup","shutdown","manual_mark","diagnostics","zha_radio","z2m_bridge","trace_batch","z2m_gesture","integration_status","z2m_inventory","z2m_device","mqtt_history","collection_status","auto_watch"}:
                                kind="ha:"+kind
                            self.emit(kind,body)
                        except (KeyError,AttributeError,TypeError,ValueError,RecursionError):
                            self.invalid+=1
                            self._reject()
            finally:
                if worker:
                    worker.cancel()
                    await asyncio.gather(worker,return_exceptions=True)

    async def monitor(self, token, url=URL):
        delay = 1
        async with ClientSession() as session:
            while True:
                try:
                    await self.connection(session,token,url)
                except Exception as exc:
                    if self.online:
                        self.emit("disconnected",dict(reason=type(exc).__name__))
                        delay = 1
                    self.online = False
                    self.radio.integrations(None, checking=True)
                    self.radio.detected = None
                    await asyncio.sleep(delay)
                    delay = min(delay*2,60)


async def build():
    opts = json.loads(Path("/data/options.json").read_text())
    store = Store(Path("/data/events.db"),opts["max_mib"],opts["reserve_mib"],opts.get("auto_unavailable",False),opts)
    rec = Recorder(store)
    if __package__:
        from .panel import panel
    else:
        from panel import panel
    app = panel(rec,options=opts)
    async def tasks(app):
        token = os.environ["SUPERVISOR_TOKEN"]
        writer = asyncio.create_task(rec.writer())
        monitor = asyncio.create_task(rec.monitor(token))
        radio = asyncio.create_task(rec.radio.run(token))
        bridge = asyncio.create_task(rec.bridge.run(token,URL))
        observer = asyncio.create_task(rec.bridge.auto.run(token,URL))
        traces = asyncio.create_task(rec.traces.serve(token,URL))
        yield
        traces.cancel()
        observer.cancel()
        bridge.cancel()
        radio.cancel()
        monitor.cancel()
        await asyncio.gather(monitor,radio,bridge,traces,observer,return_exceptions=True)
        rec.emit("shutdown",{})
        rec.stop = True
        await writer
        store.db.close()
    app.cleanup_ctx.append(tasks)
    return app


if __name__=="__main__":
    web.run_app(build(),host="0.0.0.0",port=8099,access_log=None)
