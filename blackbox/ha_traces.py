"""Small local evidence from HA traces. No variables, config, payloads or error text."""
import asyncio
from collections import OrderedDict
from datetime import datetime
import hashlib
import re
import time
from aiohttp import ClientSession

PATH = re.compile(r"(?:trigger|condition|action|sequence|choose|repeat|until|while|if|then|else|default|parallel|wait_template|wait_for_trigger|variables|[0-9]{1,6})(?:/(?:trigger|condition|action|sequence|choose|repeat|until|while|if|then|else|default|parallel|wait_template|wait_for_trigger|variables|[0-9]{1,6}))*")
RESULTS = {"finished", "failed", "error", "failed_conditions", "aborted", "cancelled",
           "stopped", "single", "max_exceeded", "condition_failed", "running", "timeout",
           "not_triggered", "failed_single", "failed_max_runs", "failed_trigger", "unknown"}


def ref(value):
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def stamp(value):
    try:
        t = datetime.fromisoformat(value)
        return t.timestamp() if t.tzinfo else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def path(value):
    if isinstance(value,str) and len(value)<=180 and PATH.fullmatch(value):
        return value


def short(row,domain,now):
    if not isinstance(row,dict) or row.get("domain")!=domain:
        return
    item,run=row.get("item_id"),row.get("run_id")
    if not all(isinstance(s,str) and 0<len(s)<=255 for s in (item,run)):
        return
    stamps=row.get("timestamp")
    if not isinstance(stamps,dict):
        return
    start,finish=stamp(stamps.get("start")),stamp(stamps.get("finish"))
    running=row.get("state")=="running"
    if start is None or start>now+5 or (finish or start)<now-600 and not running:
        return
    result=row.get("script_execution")
    if not isinstance(result,str) or result not in RESULTS:
        result="unknown"
    if running:
        result="running"
    elif row.get("not_triggered") is True:
        result="not_triggered"
    return dict(domain=domain,rule=ref(domain+"."+item),run=ref(run),
                start=start,finish=finish,last_step=path(row.get("last_step")),
                outcome=result,error=bool(row.get("error")))


def details(row):
    """Whitelist step identifiers and boolean tests. Never persist raw HA results."""
    out={}
    if not isinstance(row,dict):
        return out
    ctx=row.get("context")
    if isinstance(ctx,dict) and isinstance(ctx.get("id"),str):
        out["context_ref"]=ref(ctx["id"])
    trace=row.get("trace")
    if not isinstance(trace,dict):
        return out
    steps=[]
    for name,events in trace.items():
        if not path(name) or not isinstance(events,list):
            continue
        for event in events:
            if len(steps)>=48:
                out["truncated"]=True
                break
            if isinstance(event,dict):
                step=dict(path=name,at=stamp(event.get("timestamp")),error=bool(event.get("error")))
                result=event.get("result")
                if isinstance(result,dict) and type(result.get("result")) is bool:
                    step["pass"]=result["result"]
                steps.append(step)
        if out.get("truncated"):
            break
    out["steps"]=sorted(steps,key=lambda s:s["at"] or 0)
    return out


class TraceSampler:
    def __init__(self,rec,enabled=True):
        self.rec=rec
        self.seen=OrderedDict()
        self.status={"state":"waiting" if enabled else "disabled"}
        self.enabled=enabled
        self.changed=asyncio.Event()
        self.generation=0

    def configure(self,enabled):
        if enabled==self.enabled:
            return
        self.generation+=1
        self.enabled=enabled
        self.status={"state":"waiting" if enabled else "disabled"}
        self.changed.set()

    async def serve(self,token,url):
        """One cancellable reader, including when HA starts with traces disabled."""
        while not self.rec.stop:
            self.changed.clear()
            if not self.enabled:
                await self.changed.wait()
                continue
            worker=asyncio.create_task(self.run(token,url))
            signal=asyncio.create_task(self.changed.wait())
            try:
                await asyncio.wait((worker,signal),return_when=asyncio.FIRST_COMPLETED)
                if worker.done() and not self.changed.is_set():
                    worker.result()
                    return
            finally:
                worker.cancel()
                signal.cancel()
                await asyncio.gather(worker,signal,return_exceptions=True)


    async def sample(self,ask,now):
        rows=[]
        access={}
        skipped=0
        for domain in ("automation","script"):
            result=await ask(type="trace/list",domain=domain)
            if not isinstance(result,list):
                access[domain]="unavailable"
                continue
            access[domain]="ok"
            for raw in result:
                data=short(raw,domain,now)
                if data and self.seen.get((domain,data["rule"],data["run"]))!=(data["outcome"],data["finish"],data["last_step"]):
                    rows.append((data,raw["item_id"],raw["run_id"]))
        rows.sort(key=lambda r:(r[0]["error"],r[0]["finish"] or r[0]["start"]),reverse=True)
        # Sample distinct rules before taking repeat runs in each priority class.
        # An error from a quieter rule must survive a burst of identical failures.
        rank={}
        def priority(record):
            data=record[0]
            key=(data["error"],data["rule"])
            rank[key]=rank.get(key,0)+1
            return (not data["error"],rank[key],data["outcome"]=="running")
        rows.sort(key=priority)
        skipped=max(0,len(rows)-128)
        records=[]
        budget=4
        for data,item,run in rows[:128]:
            if budget and data["outcome"]!="running":
                budget-=1
                try:
                    detail=await ask(type="trace/get",domain=data["domain"],item_id=item,run_id=run)
                    if isinstance(detail,dict) and detail.get("run_id")==run:
                        data.update(details(detail))
                except (TimeoutError,ValueError,ConnectionError):
                    data["detail_unavailable"]=True
            records.append(data)
        ok=sum(x=="ok" for x in access.values())
        return dict(format=4,state=("ok" if ok==2 else "partial" if ok else "unavailable"),
                    access=access,records=records,skipped=skipped)

    async def poll(self,session,token,url):
        # A separate, size-limited connection cannot consume replies from the recorder.
        async with session.ws_connect(url,max_msg_size=4*1024**2) as ws:
            async def receive():
                return await asyncio.wait_for(ws.receive_json(),5)
            if (await receive()).get("type")!="auth_required":
                raise ValueError()
            await ws.send_json(dict(type="auth",access_token=token))
            if (await receive()).get("type")!="auth_ok":
                raise ValueError()
            seq=0
            async def ask(**fields):
                nonlocal seq
                seq+=1
                await ws.send_json(dict(id=seq,**fields))
                result=await receive()
                if result.get("id")==seq and result.get("success"):
                    return result.get("result")
            return await self.sample(ask,time.time())

    async def run(self,token,url):
        if not self.enabled:
            return
        generation=self.generation
        async with ClientSession() as session:
            while not self.rec.stop and self.enabled and generation==self.generation:
                if not self.rec.online or self.rec.failed or self.rec.q.qsize()>500:
                    await asyncio.sleep(5)
                    continue
                try:
                    batch=await asyncio.wait_for(self.poll(session,token,url),25)
                except Exception:
                    batch=dict(format=4,state="read_error",records=[],skipped=0)
                if not self.enabled or generation!=self.generation:
                    return
                if self.rec.online and not self.rec.stop and self.rec.q.qsize()<=500 and self.rec.emit("trace_batch",batch):
                    for row in batch["records"]:
                        self.seen[row["domain"],row["rule"],row["run"]]=(row["outcome"],row["finish"],row["last_step"])
                    while len(self.seen)>4096:
                        self.seen.popitem(last=False)
                    self.status=dict(state=batch["state"],at=time.time(),new=len(batch["records"]),
                                     details=sum("steps" in r for r in batch["records"]))
                await asyncio.sleep(60 if batch["state"] in ("ok","partial") else 300)
