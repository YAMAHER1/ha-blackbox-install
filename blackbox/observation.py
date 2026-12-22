"""Read-only targets for an in-memory observation and bounded time series."""
import math
import re
from statistics import median

ENTITY = re.compile(r"[a-z][a-z0-9_]*\.[a-z0-9_]{1,160}")
IEEE = re.compile(r"0x[0-9a-f]{16}")
GESTURE = re.compile(r"(?:(?:[a-z0-9]{1,12})_)?(?:single|double|triple|hold|release|long|press|long_press|long_release)(?:_[a-z0-9]{1,12})?")
COUNTERS = ("messages","leave_count","network_address_changes")


def ieee_id(row):
    uid = row.get("unique_id")
    if row.get("platform") == "mqtt" and isinstance(uid,str):
        m = re.match(r"^(0x[0-9a-f]{16})(?:_|$)",uid.lower())
        if m:
            return m[1]


def node_rows(devices):
    """Only numeric fields for exact addresses. Never persist aliases or raw topics."""
    rows=[]
    for address,obj in devices.items():
        key=address.lower()
        if not IEEE.fullmatch(key):
            continue
        row=dict(address=key)
        for k in COUNTERS:
            n=obj.get(k)
            if type(n) is int and 0<=n<=2**48:
                row[k]=n
        if len(row)>1:
            rows.append(row)
        if len(rows)>=512:
            break
    return rows


def button_topics(option,base):
    """Exact opt-in state topics. One per address, no wildcard subscriptions."""
    topics={}
    for pair in str(option or "")[:2048].split(",")[:16]:
        address,_,name=pair.strip().partition("=")
        if (IEEE.fullmatch(address) and re.fullmatch(r"[\w .-]{1,80}",name)
                and name not in ("bridge",".","..") and name==name.strip()):
            k=base+"/"+name
            topics[k]=address if k not in topics else None
    return {k:v for k,v in topics.items() if v}


class Goal:
    """Observation runs alongside the ring buffer. Never creates protected windows."""
    def __init__(self):
        self.data={}
    def set(self,uid,kind,hours,now):
        if not isinstance(uid,str) or not ENTITY.fullmatch(uid) or kind not in ("cycle","loss","launch"):
            raise ValueError()
        if hours not in (1,6,12,24,48,72) or (kind=="launch" and not uid.startswith("automation.")):
            raise ValueError()
        self.data=dict(uid=uid,kind=kind,start=now,until=now+3600*hours,state="waiting",count=0)

    def update(self,now,kind="",body=None):
        d=self.data
        if not d or d["state"] not in ("waiting","running","tail"):
            return d
        if kind in ("disconnected","loss","startup","shutdown") or now<d["start"]:
            d.update(state="interrupted",end=now)
        elif d["state"]=="tail" and now>=d["tail_until"]:
            d.update(state="done",end=d["tail_until"])
        elif now>=d["until"]:
            d.update(state="timeout",end=d["until"])
        elif d["state"]!="tail" and kind in ("state_changed","automation_triggered"):
            row=body.get("data") if isinstance(body,dict) else None
            if not isinstance(row,dict) or row.get("entity_id")!=d["uid"]:
                return d
            matched=kind=="automation_triggered" and d["kind"]=="launch"
            if kind=="state_changed":
                old,new=[x.get("state") if isinstance(x,dict) else None for x in (row.get("old_state"),row.get("new_state"))]
                if old!=new and d["kind"]=="cycle":
                    if (old,new)==("off","on"):
                        d.update(state="running",on=now)
                    elif d["state"]=="running":
                        matched=(old,new)==("on","off")
                        if not matched:
                            d.update(state="waiting")
                            d.pop("on",None)
                if d["kind"]=="loss" and old not in ("unknown","unavailable",None) and new=="unavailable":
                    d["count"]+=1
                    matched=d["count"]==3
            if matched:
                d.update(state="tail",hit=now,tail_until=min(now+120,d["until"]))
        return d


def rhythm(steps):
    """Robust reference from the first half, EWMA/CUSUM on the held-out half."""
    v=[s for s in steps if 0<s<=259200][-64:]
    if len(v)<16:
        return None
    baseline=v[:len(v)//2]
    med=median(baseline)
    mad=median(abs(x-med) for x in baseline)
    scale=max(1,med*.1,1.4826*mad)
    ewma=med
    up=down=0
    for x in v[len(baseline):]:
        ewma=.25*x+.75*ewma
        delta=max(-5,min(5,(x-med)/scale))
        up=max(0,up+delta-.5)
        down=max(0,down-delta-.5)
    # Intervals between changes are not radio heartbeats.
    out=dict(n=len(v),median_s=round(med,3),mad_s=round(mad,3),ewma_s=round(ewma,3),
             cusum_up=round(up,2),cusum_down=round(down,2),
             shift="slower" if up>=8 and ewma>med+scale else
                   "faster" if down>=8 and ewma<med-scale else "none")
    center=median(v)
    y=[x-center for x in v]
    peaks=[]
    for lag in range(1,min(12,len(v)//4)+1):
        a,b=y[:-lag],y[lag:]
        den=math.sqrt(sum(i*i for i in a)*sum(j*j for j in b))
        if den:
            peaks.append((sum(i*j for i,j in zip(a,b))/den,-lag))
    if peaks and max(peaks)[0]>=.8:
        ac,lag=max(peaks)
        out.update(candidate_lag=-lag,autocorrelation=round(ac,3))
    return out


class Evidence:
    def __init__(self):
        self.nodes={}
        self.last={}
        self.health_stamps={}
        self.segment=0
        self.limited=False
        self.parents={}
        self.ties={}
        self.limit=20000

    def event(self,t,kind,body,seq,broken):
        if broken:
            self.segment+=1
            self.last.clear()
            self.parents.clear()
        if not isinstance(body,dict):
            return
        if kind=="z2m_bridge" and body.get("kind")=="health":
            self.health(t,body)
        data=body.get("data")
        ctx=body.get("context")
        if not isinstance(data,dict) or not isinstance(ctx,dict):
            return
        uid=data.get("entity_id")
        if not isinstance(uid,str):
            return
        if kind=="state_changed":
            old,new=data.get("old_state"),data.get("new_state")
            key=ctx.get("id")
            if isinstance(key,str) and isinstance(old,dict) and isinstance(new,dict):
                if len(self.parents)>=2048:
                    self.parents.pop(next(iter(self.parents)))
                self.parents[key]=(uid,t,old.get("state")==new.get("state") and old.get("attributes")!=new.get("attributes"))
        if kind=="automation_triggered":
            cause=ctx.get("parent_id")
            if isinstance(cause,str) and cause in self.parents and len(self.ties)<self.limit:
                self.ties[seq]=self.parents[cause]

    def health(self,t,b):
        base=b.get("network_ref")
        rows=b.get("nodes")
        if not isinstance(rows,list) or not isinstance(base,str) or not re.fullmatch("[a-f0-9]{16}",base):
            return
        if b.get("nodes_partial"):
            self.limited=True
        stamp=b.get("response_time")
        if type(stamp) in (int,float) and 1e12<=stamp<=1e14 and b.get("retained") is False:
            if base not in self.health_stamps and len(self.health_stamps)>=128:
                self.limited=True
                return
            stamps=self.health_stamps.setdefault(base,[])
            if stamp in stamps:
                return
            stamps.append(stamp)
            del stamps[:-64]
        for row in rows[:512]:
            key=row.get("address") if isinstance(row,dict) else None
            if not isinstance(key,str) or not IEEE.fullmatch(key):
                continue
            index=(base,key)
            if index not in self.nodes and len(self.nodes)>=1024:
                self.limited=True
                return
            item=self.nodes.setdefault(index,dict(network_ref=base,address=key,reports=0,cached=0,resets=0))
            if b.get("retained") is not False:
                item["cached"]+=1
                continue
            stamp=b.get("response_time")
            if type(stamp) not in (int,float) or not 1e12<=stamp<=1e14:
                stamp=None
            values={k:v for k,v in row.items() if k in COUNTERS and type(v) is int and 0<=v<=2**48}
            if not values:
                continue
            uptime=b.get("uptime_sec")
            if type(uptime) not in (int,float):
                uptime=None
            mode=b.get("reset_on_check")
            mode=mode if type(mode) is bool else None
            item.update(received=t,reported_ms=stamp,latest=values,delta=None,
                        reset_on_check=mode,interval=values if mode is True else None)
            item["reports"]+=1
            prev=self.last.get(index)
            if prev:
                ts,u,old,prior_mode=prev
                if ((uptime is not None and u is not None and uptime<u) or
                        (mode is False and prior_mode is False and
                         any(values[k]<old[k] for k in old.keys() & values.keys()))):
                    item["resets"]+=1
                elif mode is False and prior_mode is False and stamp and ts and stamp>ts:
                    item["delta"]={k:values[k]-old[k] for k in old.keys() & values.keys()}
            self.last[index]=(stamp,uptime,values,mode)
