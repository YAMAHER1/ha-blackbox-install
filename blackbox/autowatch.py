"""Passive incident selection. No MQTT publishes, wildcards, active scans or device I/O."""
import asyncio
import hashlib
import json
import math
import re
import time
from collections import defaultdict, deque
from statistics import median

if __package__:
    from .observation import ieee_id, ENTITY
    from .review import event_time
    from .telemetry import obj, rows
else:
    from observation import ieee_id, ENTITY
    from review import event_time
    from telemetry import obj, rows

SLOTS = 3
WINDOW = 3600
COOLDOWN = 60
BAD = ("unknown", "unavailable", None)
OUTPUT = ("switch", "light", "valve", "fan", "climate", "cover", "lock")
MEASURE = ("temperature","humidity","pressure","atmospheric_pressure","carbon_dioxide","power","voltage","illuminance")
# Only use known discovery patterns to suggest a base. No heuristic subscription.
DISCOVERY = re.compile(r"(?:switch(?:_l[1-9]\d?)?|light|last_seen|linkquality|battery|temperature|humidity|pressure|co2|power|voltage|current|energy|contact|occupancy|smoke|illuminance)_([\w.-]+(?:/[\w.-]+)*)")


def identity(entry):
    addr = ieee_id(entry)
    if not addr:
        return None, None
    suffix = entry["unique_id"][len(addr)+1:]
    domain = entry.get("entity_id","").partition(".")[0]
    if (domain=="switch" and not suffix.startswith("switch_")
            or domain=="light" and not suffix.startswith("light_")
            or domain=="sensor" and suffix.startswith(("switch_","light_"))
            or domain not in ("switch","light","sensor","binary_sensor")):
        return addr, None
    match = DISCOVERY.fullmatch(suffix)
    if not match:
        return addr, None
    base = match[1]
    if len(base)>128 or base.endswith("/bridge") or any(k in (".","..") for k in base.split("/")):
        return addr, None
    return addr, base


def node_links(zigbee, network, addresses):
    """Undirected observed neighbors for ranking only. This never requests a map."""
    result = defaultdict(set)
    mapping = {hashlib.sha256(addr.encode()).hexdigest()[:24]:did for did,addr in addresses.items()}
    for entries, mqtt in ((zigbee,False),(network,True)):
        by_nwk = {}
        pairs = []
        for row in rows(entries,1024):
            did = row.get("device_reg_id")
            if mqtt:
                did = mapping.get(did)
            nwk = row.get("nwk")
            if isinstance(did,str) and type(nwk) is int:
                by_nwk[nwk] = did if nwk not in by_nwk else None
                pairs.append((did,row))
        for did,row in pairs:
            for n in rows(row.get("neighbors"),128):
                peer = by_nwk.get(n.get("nwk")) if type(n.get("nwk")) is int else None
                if peer and peer!=did:
                    result[did].add(peer)
                    result[peer].add(did)
    return result


def family(uid, record, state):
    domain=uid.partition(".")[0]
    cls=obj(state.get("attributes")).get("device_class") or record.get("original_device_class") or record.get("device_class")
    if domain in OUTPUT:
        return "relay" if domain in ("switch","light") else domain
    if domain in ("sensor","binary_sensor"):
        if isinstance(cls,str) and cls:
            return cls
        for kind in MEASURE:
            if uid.endswith("_"+kind):
                return kind
        if uid.endswith("_co2"):
            return "carbon_dioxide"
        return domain


def problem(uid, channel, state):
    if not state or obj(state.get("attributes")).get("restored"):
        return
    value=state.get("state")
    if value=="unavailable":
        return (100 if uid.partition(".")[0] in OUTPUT else 68,"unavailable")
    if value=="unknown":
        return (40,"unknown")
    if channel in ("humidity","pressure","atmospheric_pressure","carbon_dioxide"):
        try:
            n=float(value)
        except (ValueError,TypeError,OverflowError):
            return
        if math.isfinite(n) and (n<=0 or (channel=="humidity" and n>100)):
            return (86,"range")


class Fleet:
    """Bounded device/channel index shared by live selection and offline comparisons."""
    def __init__(self,registry,devices,states,zigbee=None,network=None,options=None):
        self.by_uid={}
        self.channels=defaultdict(list)
        self.roles={}
        self.attrs={}
        self.hints=defaultdict(set)
        self.addresses={}
        self.bases={}
        self.preferred=defaultdict(set)
        self.limited=False
        options=options or {}
        self.critical=set(str(options.get("critical_loads","")).split(","))
        devs={d["id"]:d for d in rows(devices,30000) if isinstance(d.get("id"),str)}
        variants=defaultdict(set)
        sources=defaultdict(set)
        owners=defaultdict(set)
        strong=defaultdict(set)
        bridges=defaultdict(set)
        for uid,rec in registry.items():
            if not isinstance(uid,str) or not ENTITY.fullmatch(uid) or not isinstance(rec,dict):
                continue
            did=rec.get("device_id")
            if not isinstance(did,str) or rec.get("disabled_by") or devs.get(did,{}).get("disabled_by"):
                continue
            platform=rec.get("platform")
            addr,base=identity(dict(rec,entity_id=uid))
            if platform!="zha" and not addr:
                continue
            if len(self.by_uid)>=8192 or (did not in self.attrs and len(self.attrs)>=1024):
                self.limited=True
                break
            if addr:
                variants[did].add(addr)
                owners[addr].add(did)
                if base:
                    sources[did].add(base)
                    self.hints[base].add(addr)
                    if rec["unique_id"][19:].startswith(("last_seen_","linkquality_")):
                        strong[did].add(base)
                        via=devs.get(did,{}).get("via_device_id")
                        if isinstance(via,str):
                            bridges[via].add(base)
            dev=devs.get(did,{})
            area=rec.get("area_id") or dev.get("area_id")
            self.attrs.setdefault(did,(platform,area,dev.get("via_device_id"),dev.get("model"),rec.get("config_entry_id")))
            if rec.get("entity_category") in ("config","diagnostic") or uid.endswith(("_linkquality","_last_seen","_battery")):
                continue
            role=family(uid,rec,obj(states.get(uid)))
            if role in (None,"timestamp","battery","signal_strength"):
                continue
            self.roles[uid]=role
            self.channels[did].append(uid)
            self.by_uid[uid]=did
        for did,addrs in variants.items():
            addr=next(iter(addrs))
            via=self.attrs[did][2]
            expected=strong.get(did) or bridges.get(via)
            valid=sources[did] & expected if expected else sources[did]
            if len(addrs)==1 and len(owners[addr])==1 and len(valid)==1:
                self.addresses[did]=addr
                self.bases[did]=next(iter(valid))
        # A configurable switch on a sensor (LED, calibration, etc.) is not a relay.
        # Only the plain and numbered Z2M switch discovery channels are comparable.
        for uid,did in list(self.by_uid.items()):
            if uid.startswith("switch.") and did in self.addresses:
                unique=registry[uid].get("unique_id","")
                suffix="_"+self.bases[did]
                if not unique.endswith(suffix) or not re.fullmatch(r"switch(?:_l[1-9]\d?)?",unique[19:-len(suffix)]):
                    del self.by_uid[uid]
                    self.channels[did].remove(uid)
                    if not self.channels[did]:
                        del self.channels[did]
        distinct=set(self.bases.values())
        self.suggested=next(iter(distinct)) if len(distinct)==1 else ""
        self.links=node_links(zigbee,network,self.addresses)
        for entry in str(options.get("colocated",""))[:4096].split(",")[:64]:
            ids=[self.by_uid.get(x.strip()) for x in entry.split("+")]
            if len(ids)==2 and all(ids) and ids[0]!=ids[1]:
                self.preferred[ids[0]].add(ids[1])
                self.preferred[ids[1]].add(ids[0])
        self.index=defaultdict(set)
        for uid,did in self.by_uid.items():
            self.index[self.attrs[did][0],self.roles[uid]].add(did)

    def candidates(self,uid,states,at,include_down=False):
        did=self.by_uid.get(uid)
        if not did:
            return []
        role=self.roles[uid]
        platform,area,via,model,entry=self.attrs[did]
        pool=self.index[platform,role] | self.preferred.get(did,set())
        out=[]
        for other in pool:
            if other==did:
                continue
            p,a,v,m,e=self.attrs[other]
            owner=other in self.preferred.get(did,())
            if not owner and (p!=platform or self.bases.get(other)!=self.bases.get(did) or
                              (entry and e and entry!=e) or (via and v and via!=v)):
                continue
            peer_choices=[]
            for key in self.channels[other]:
                if self.roles[key]!=role and not owner:
                    continue
                st=obj(states.get(key))
                known=st.get("state") not in BAD and not obj(st.get("attributes")).get("restored")
                if not known and not include_down:
                    continue
                stamp=event_time(st.get("last_reported"))
                recent=bool(stamp and 0<=at-stamp<=600)
                peer_choices.append((self.roles[key]==role,known,recent,key))
            if not peer_choices:
                continue
            _,known,recent,key=max(peer_choices)
            facts=[]
            if owner:
                facts.append("owner")
            if other in self.links.get(did,()):
                facts.append("mesh")
            if area and a==area:
                facts.append("area")
            if model and m==model:
                facts.append("model")
            if via and v==via:
                facts.append("gateway")
            if not any(k in facts for k in ("owner","area","mesh","model")):
                continue
            if role in ("sensor","binary_sensor") and not owner and "model" not in facts:
                continue
            if role=="relay" and not owner and "model" not in facts:
                environment={"carbon_dioxide","humidity","atmospheric_pressure","pressure"}
                if any(self.roles[k] in environment for k in self.channels[other]):
                    continue
            if not owner and area and a and area!=a and "mesh" not in facts:
                continue
            if recent:
                facts.append("recent")
            score=sum(w for k,w in (("owner",100),("mesh",10),("area",8),("model",6),
                                    ("gateway",3),("recent",2)) if k in facts)
            out.append((score+int(known),key,other,facts))
        return sorted(out,key=lambda item:(-item[0],item[1]))[:8]


def load_view(snapshots,network,options):
    def load(src):
        return json.loads(snapshots.get(src,b"[]"))
    def indexed(src):
        return {r["entity_id"]:r for r in rows(load(src),30000) if isinstance(r.get("entity_id"),str)}
    states=indexed("states")
    fleet=Fleet(indexed("entities"),load("devices"),states,load("zigbee"),network,options)
    return fleet,{k:compact(v) for k,v in states.items() if k in fleet.by_uid}


def compact(state):
    return dict(state=state.get("state"),last_reported=state.get("last_reported"),
                attributes={"restored":bool(obj(state.get("attributes")).get("restored"))})


class Rhythm:
    """Last 24 observed HA report intervals. A stable value is never a failure by itself."""
    def __init__(self):
        self.stamp=None
        self.steps=deque(maxlen=24)
        self.same=0
        self.value=None

    def observe(self,state,now):
        stamp=event_time(state.get("last_reported"))
        if state.get("state") in BAD or obj(state.get("attributes")).get("restored"):
            self.stamp=None
            return
        if not stamp or stamp>now+2 or (self.stamp and stamp<=self.stamp):
            return
        if self.stamp and stamp-self.stamp>=1:
            self.steps.append(round(stamp-self.stamp,2))
            self.same+=int(self.value==state.get("state"))
        self.stamp,self.value=stamp,state.get("state")

    def summary(self,now):
        typical=round(median(self.steps),1) if self.steps else None
        threshold=max(900,4*sorted(self.steps)[math.ceil(.9*len(self.steps))-1]) if len(self.steps)>=5 else None
        age=round(max(0,now-self.stamp)) if self.stamp else None
        return dict(samples=len(self.steps),median_s=typical,same=self.same,age_s=age,limit_s=threshold,
                    overdue=bool(threshold and age is not None and age>threshold))


class AutoWatch:
    """The recorder feeds committed events. Only this worker changes automatic subscriptions."""
    def __init__(self,bridge):
        self.bridge=bridge
        self.fleet=None
        self.states={}
        self.rhythms={}
        self.dirty=asyncio.Event()
        self.pending=deque(maxlen=256)
        self.snapshot_at=0
        self.reset()

    def reset(self):
        self.selected={}
        self.until=0
        self.next_change=0
        self.last_turn={}
        self.uncovered={}
        self.recent_live={}
        self.incidents={}
        self.alarms=[]
        self.hold=[]
        self.state="waiting"
        self.history_queue=deque(maxlen=SLOTS)
        self.pending.clear()
        self.dirty.set()

    @property
    def enabled(self):
        return bool(self.bridge.rec.store.options.get("auto_diagnostics",True))

    def status(self):
        return dict(state=self.state, scanned=len(self.fleet.channels) if self.fleet else 0,
                    suggested=self.fleet.suggested if self.fleet else "",
                    needs_base=bool(self.fleet and self.fleet.hints and not self.fleet.suggested),
                    active=self.hold, remaining=max(0,int(self.until-time.monotonic())),
                    problems=len(self.alarms),issues=[dict(entity_id=uid,reason=reason)
                        for _,_,uid,reason in self.alarms[:6]] if self.enabled else [],
                    limited=bool(self.fleet and self.fleet.limited))

    def snapshot(self,fleet,states,at):
        previous=self.fleet
        self.fleet=fleet
        if self.recent_live:
            current=set(fleet.addresses.values())
            self.recent_live={a:t for a,t in self.recent_live.items() if a in current and t>=at-300}
        self.uncovered={uid:t for uid,t in self.uncovered.items() if previous and uid in fleet.by_uid
                        and previous.by_uid.get(uid)==fleet.by_uid[uid] and t>at}
        if not self.enabled:
            self.rhythms.clear()
            self.states={}
            return {}
        if previous is None or at-self.snapshot_at>660 or at<self.snapshot_at:
            self.rhythms.clear()
        self.snapshot_at=at
        self.states=states
        # A state event received during the slow snapshot walk wins over the older snapshot.
        for t,uid,value in self.pending:
            if t>at and uid in fleet.by_uid:
                self.states[uid]=value
        self.pending.clear()
        baseline={}
        rhythm={}
        for uid,did in fleet.by_uid.items():
            value=self.states.get(uid,{})
            old=self.rhythms.get(uid) if previous and previous.by_uid.get(uid)==did else None
            metric=rhythm[uid]=old or Rhythm()
            metric.observe(value,at)
            baseline[uid]=metric.summary(at)
        self.rhythms=rhythm
        self.incidents={k:v for k,v in self.incidents.items() if k in fleet.by_uid and
                        previous and previous.by_uid.get(k)==fleet.by_uid[k] and v[0]>=at-300}
        self.alarms=self.ranked(at)
        suspects=[]
        for did,_,uid,reason in self.alarms[:32]:
            item=dict(entity_id=uid,reason=reason)
            matches=fleet.candidates(uid,self.states,at)
            if matches:
                _,key,_,basis=matches[0]
                item.update(peer=key,basis=basis)
            suspects.append(item)
        self.dirty.set()
        return dict(at=at,baseline=baseline,active=self.hold,issues=suspects,limited=fleet.limited)

    def event(self,t,kind,body):
        if not self.enabled:
            return
        if kind in ("loss","disconnected","startup","shutdown") and t>=self.snapshot_at:
            self.recent_live.clear()
            self.uncovered.clear()
            self.rhythms.clear()
            self.incidents.clear()
            self.pending.clear()
            self.snapshot_at=0
            self.dirty.set()
            return
        if kind=="z2m_device" and self.fleet and body.get("kind")=="reading" and body.get("retained") is False:
            addr=body.get("address")
            if (isinstance(addr,str) and addr in self.fleet.addresses.values() and self.bridge.base and
                    body.get("network_ref")==hashlib.sha256(self.bridge.base.encode()).hexdigest()[:16]):
                self.recent_live[addr]=t
                for uid in list(self.uncovered):
                    if self.fleet.addresses.get(self.fleet.by_uid.get(uid))==addr and self.states.get(uid,{}).get("state")=="on":
                        self.uncovered.pop(uid,None)
            return
        if kind!="state_changed":
            return
        data=obj(body.get("data"))
        uid=data.get("entity_id")
        if not self.fleet or not isinstance(uid,str) or uid not in self.fleet.by_uid:
            return
        value=compact(obj(data.get("new_state")))
        self.pending.append((t,uid,value))
        if t<self.snapshot_at:
            return
        self.states[uid]=value
        if (value.get("state")=="on" and obj(data.get("old_state")).get("state")=="off"
                and (uid in self.fleet.critical or uid.startswith(("switch.","fan.")))):
            addr=self.fleet.addresses.get(self.fleet.by_uid[uid])
            if addr and self.recent_live.get(addr,0)<t-2:
                self.uncovered[uid]=t+7200
                self.dirty.set()
        issue=problem(uid,self.fleet.roles[uid],value)
        if issue:
            self.incidents[uid]=(t,issue)
            self.dirty.set()

    def ranked(self,now):
        fleet=self.fleet
        best={}
        for uid,did in fleet.by_uid.items():
            role=fleet.roles[uid]
            st=self.states.get(uid,{})
            flag=problem(uid,role,st)
            previous=self.incidents.get(uid)
            if previous and now-previous[0]<=300 and (not flag or previous[1]>flag):
                flag=previous[1]
            if not flag and role in MEASURE and uid in self.rhythms and st.get("state") not in BAD:
                addr=fleet.addresses.get(did)
                if self.rhythms[uid].summary(now)["overdue"] and self.recent_live.get(addr,0)<now-300:
                    flag=(58,"silent")
            if not flag and self.uncovered.get(uid,0)>now:
                flag=(68,"cycle")
            if not flag:
                continue
            priority,why=flag
            priority+=20 if uid in fleet.critical else 0
            other=best.get(did)
            if not other or priority>other[0]:
                best[did]=(priority,uid,why)
        # Fair rotation on the next window, with the most serious new incidents first.
        return sorted(((did,*v) for did,v in best.items()),
                      key=lambda x:(0 if x[3]=="cycle" and x[2] in fleet.critical else 1,
                                    self.last_turn.get(x[0],0),-x[1],x[2]))

    def plan(self,now):
        b=self.bridge
        fleet=self.fleet
        self.alarms=self.ranked(now)
        excluded={d["address"] for d in obj(b.catalog.get("devices")).get("items",[])
                  if d.get("disabled") or d.get("type")=="Coordinator"}
        available={did:addr for did,addr in fleet.addresses.items()
                   if addr in b.aliases and addr not in excluded and fleet.bases.get(did)==b.base}
        faults={item[0] for item in self.alarms}
        queue=[item for item in self.alarms if item[0] in available]
        chosen={}
        for did,score,uid,why in queue:
            if len(chosen)>=SLOTS:
                break
            chosen[did]=dict(address=available[did],entity_id=uid,reason=why)
            # Reserve at most one comparison slot. Leave room for another independent failure.
            if len(chosen)!=1:
                continue
            for _,key,peer,facts in fleet.candidates(uid,self.states,now):
                if peer in available and peer not in faults:
                    chosen[peer]=dict(address=available[peer],entity_id=key,reason="comparison",
                                      target=uid,basis=facts)
                    break
        return list(chosen.values())

    def cancel(self,reason):
        b=self.bridge
        if self.selected:
            if not b.rec.failed and not b.rec.stop:
                b.rec.emit("auto_watch",dict(action="stop",reason=reason))
            self.selected={}
            self.hold=[]
            self.until=0
            self.history_queue.clear()
            b.reload_buttons()
        self.state=reason

    def choose(self,now,clock):
        b=self.bridge
        rec=b.rec
        if not self.enabled:
            self.cancel("disabled")
            self.uncovered.clear()
            self.recent_live.clear()
            self.rhythms.clear()
            self.alarms=[]
            self.states={}
            self.incidents.clear()
            return
        if b.track:
            self.cancel("manual")
            return
        if self.selected and (clock>=self.until or any(b.aliases.get(k)!=v for k,v in self.selected.items())):
            self.cancel("expired")
        if not self.fleet or not self.snapshot_at or now-self.snapshot_at>660 or not rec.online:
            self.state="waiting"
            return
        if not b.base or not rec.store.options.get("z2m_inventory"):
            self.alarms=self.ranked(now)
            self.cancel("ha_only")
            return
        if not b.aliases or b.state!="listening":
            self.state="connecting"
            return
        if rec.failed or rec.q.qsize()>=rec.q.maxsize//10 or b.scanning():
            self.state="busy"
            return
        if clock<self.next_change:
            if self.selected:
                self.state="active"
            return
        if self.selected:
            allowed={(did,addr) for did,addr in self.fleet.addresses.items() if self.fleet.bases.get(did)==b.base}
            if any((self.fleet.by_uid.get(r["entity_id"]),r["address"]) not in allowed for r in self.hold):
                self.cancel("remapped")
                return
            if len(self.selected)>=SLOTS:
                self.state="active"
                return
        new=self.plan(now)
        slots=list(self.hold)
        for row in new:
            if row["address"] not in self.selected and len(slots)<SLOTS:
                slots.append(row)
        if len(slots)==len(self.selected):
            self.state="active" if self.selected else "ready"
            return
        until=self.until or clock+WINDOW
        event=dict(action="start" if not self.selected else "extend", targets=slots, end=now+until-clock)
        if not rec.emit("auto_watch",event):
            self.state="busy"
            return
        for row in slots:
            if row["address"] not in self.selected:
                self.history_queue.append(row["address"])
                self.uncovered.pop(row["entity_id"],None)
            self.selected[row["address"]]=b.aliases[row["address"]]
            self.last_turn[self.fleet.by_uid[row["entity_id"]]]=clock
        self.hold=slots
        self.until=until
        self.next_change=clock+COOLDOWN
        self.state="active"
        b.reload_buttons()

    async def run(self,token,url):
        b=self.bridge
        while not b.rec.stop:
            self.dirty.clear()
            try:
                self.choose(time.time(),time.monotonic())
                # Pull bounded pre-incident history from HA, one device at a time.
                if (self.history_queue and self.state=="active" and b.state=="listening"
                        and not b.scanning() and not b.rec.failed and b.rec.q.qsize()<b.rec.q.maxsize//10
                        and time.monotonic()>=getattr(b,"next_recent",0)):
                    addr=self.history_queue.popleft()
                    if addr in self.selected:
                        try:
                            await b.recent(addr,token,url,automatic=True)
                        except Exception:
                            if addr in self.selected and self.enabled:
                                b.rec.emit("auto_watch",dict(action="history_unavailable",address=addr))
            except Exception:
                # The recorder and manual MQTT subscriptions must survive bad metadata.
                self.state="limited"
            delay=15 if not self.until else min(15,max(1,self.until-time.monotonic()))
            try:
                await asyncio.wait_for(self.dirty.wait(),delay)
                await asyncio.sleep(.5)
            except TimeoutError:
                pass
