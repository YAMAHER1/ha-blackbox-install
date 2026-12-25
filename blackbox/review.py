"""Read-only, bounded checks for the local technical audit. Never render templates."""
from bisect import bisect_left
from collections import defaultdict, deque
from datetime import datetime
import hashlib
import math
import re
from statistics import median

ENTITY = re.compile(r"[a-z][a-z0-9_]*\.[a-z0-9_]{1,200}")


def items(value):
    return value if isinstance(value, list) else [value] if value is not None else []


def enabled(obj):
    if not isinstance(obj,dict):
        return False
    value=obj.get("enabled","true")
    return isinstance(value,str) and value.lower() in ("true","yes","on","1")


def number(x):
    try:
        n = float(x)
        return n if math.isfinite(n) else None
    except (TypeError, ValueError, OverflowError):
        return None


def seconds(x):
    if isinstance(x, dict):
        scales = {"hours":3600,"minutes":60,"seconds":1,"milliseconds":0.001}
        if not x or len(x)>4 or any(k not in scales or number(v) is None for k,v in x.items()):
            return None
        return sum(scales[k]*float(v) for k,v in x.items())
    if isinstance(x, str) and re.fullmatch(r"\d{1,3}:\d\d:\d\d", x):
        return sum(int(a)*b for a,b in zip(x.split(":"),(3600,60,1)))
    return number(x)


def targets(step, by_id, registry):
    for source in (step,step.get("target"),step.get("data")):
        if not isinstance(source, dict):
            continue
        for uid in items(source.get("entity_id")):
            if not isinstance(uid,str):
                continue
            if ENTITY.fullmatch(uid):
                yield uid
            elif by_id.get(uid):
                name=by_id[uid]
                if not source.get("device_id") or source["device_id"]==registry[name].get("device_id"):
                    yield name


def command(step):
    action = step.get("service",step.get("action",step.get("type")))
    verb = action.split(".")[-1] if isinstance(action,str) else None
    return verb if verb in ("turn_on","turn_off","toggle") else None


def simulate(loop, by_id, registry):
    """Only deterministic count/ON/delay/OFF loops. Stop at any unsupported step."""
    count = number(loop.get("count"))
    if count is None or not 2 <= count <= 32 or not count.is_integer():
        return
    steps=items(loop.get("sequence"))
    if len(steps)>32:
        return
    elapsed=0
    schedule=[]
    target=None
    for i in range(1,int(count)+1):
        for step in steps:
            if not isinstance(step,dict):
                return
            if not enabled(step):
                return
            if "if" in step:
                cond=items(step["if"])
                if len(cond)!=1 or not enabled(cond[0]) or cond[0].get("condition")!="template" or "else" in step:
                    return
                if not isinstance(cond[0].get("value_template"),str):
                    return
                match=re.fullmatch(r"\s*{{\s*repeat\.index\s*<\s*(\d{1,3})\s*}}\s*", str(cond[0].get("value_template","")))
                then=items(step.get("then"))
                if not match or len(then)!=1 or not enabled(then[0]) or "delay" not in then[0]:
                    return
                if i>=int(match[1]):
                    continue
                step=then[0]
            if "delay" in step:
                delay=seconds(step["delay"])
                if delay is None or not 0<=delay<=86400:
                    return
                elapsed+=delay
                continue
            names=[]
            for name in targets(step,by_id,registry):
                names.append(name)
                if len(names)>1:
                    return
            verb=command(step)
            if len(names)!=1 or verb not in ("turn_on","turn_off") or (target and names[0]!=target):
                return
            target=names[0]
            schedule.append((elapsed,verb))
            if len(schedule)>64:
                return
    ons=[t for t,v in schedule if v=="turn_on"]
    if len(ons)<2 or not any(ons[0]<t<ons[1] and v=="turn_off" for t,v in schedule):
        return
    # Verify a real ON interval and a real rest interval before inserting faults.
    if len(schedule)%2 or any(v!=("turn_on" if i%2==0 else "turn_off")
                              for i,(_,v) in enumerate(schedule)):
        return
    offs=[t for t,v in schedule if v=="turn_off"]
    if any(b<=a for a,b in zip(ons,offs)):
        return
    stop=(ons[0]+offs[0])/2
    cases=[]
    def replay(fault,at):
        running=False
        result=dict(fault=fault,at_s=at)
        for t,verb in schedule:
            if "on_at_fault" not in result and t>at:
                result["on_at_fault"]=running
                if fault=="ha_restart":
                    break
                if fault in ("external_off","off_in_pause"):
                    running=False
                # A guard input alone cannot cancel a literal count loop.
            if t==offs[0] and verb=="turn_off" and fault=="lost_first_off":
                continue
            if t>at and verb=="turn_on" and "next_on_s" not in result:
                result.update(next_on_s=t,still_on_before_next=running)
            running=verb=="turn_on"
        result["on_at_end_of_model"]=running
        cases.append(result)
    for fault in ("external_off","permission_removed","ha_restart","lost_first_off"):
        replay(fault,stop)
    replay("off_in_pause",(offs[0]+ons[1])/2)
    replay("permission_removed_before_restart",ons[1]-min(1,(ons[1]-offs[0])/2))
    return dict(entity_id=target,on_s=ons,off_s=offs,injected_off_s=stop,
                next_on_s=ons[1],duration_s=elapsed,cases=cases)


def rule_checks(rule, by_id, registry, states):
    findings=[]
    writes=set()
    trials=[]
    triggers=[]
    actions=rule.get("actions",rule.get("action"))
    description=rule.get("description","")
    description=description[:1024] if isinstance(description,str) else ""
    if not actions:
        findings.append(dict(code="empty_actions"))
    stack=[(rule,"",False)]
    seen=set()
    budget=4000
    while stack:
        node,path,active=stack.pop()
        if not isinstance(node,(dict,list)) or (id(node),active) in seen:
            continue
        seen.add((id(node),active))
        budget-=1
        if budget<0 or len(path)>512 or len(node)>4000 or len(findings)>=64:
            findings.append(dict(code="limit"))
            break
        if isinstance(node,list):
            stack.extend((v,path+"/"+str(j),active) for j,v in enumerate(node))
            continue
        if not enabled(node):
            continue
        for key,val in node.items():
            if isinstance(val,(dict,list)) and key not in ("data","metadata","variables"):
                stack.append((val,path+"/"+str(key)[:40],active or key in ("actions","action")))
        kind=node.get("trigger",node.get("platform"))
        numeric=kind=="numeric_state" or node.get("condition")=="numeric_state"
        verb=command(node) if active else None
        if active and isinstance(node.get("repeat"),dict) and len(trials)<4:
            trial=simulate(node["repeat"],by_id,registry)
            if trial:
                trials.append(dict(path=path,**trial))
        if not (numeric or verb or kind=="state"):
            continue
        for uid in targets(node,by_id,registry):
            if len(writes)+len(triggers)+len(findings)>128:
                findings.append(dict(code="limit"))
                break
            if verb:
                writes.add((uid,verb))
            if kind=="state" and node.get("to") in ("on","off") and not any(
                    k in node for k in ("for","attribute","not_from","not_to")) and (
                    "from" not in node or isinstance(node["from"],str)):
                triggers.append((uid,node.get("from"),node["to"]))
            if not numeric or "value_template" in node:
                continue
            attr=node.get("attribute")
            attrs=states.get(uid,{}).get("attributes") or {}
            def flag(code,**details):
                findings.append(dict(code=code,path=path,entity_id=uid,**details))
            if isinstance(attr,str) and isinstance(attrs.get(attr),(dict,list,bool)):
                flag("non_numeric_attribute")
                if re.fullmatch(r"[a-zA-Z0-9_]{1,80}",attr):
                    findings[-1]["attribute"]=attr
            if kind=="numeric_state":
                flag("requires_crossing")
            unit=attrs.get("unit_of_measurement")
            for key in ("below","above"):
                value=number(node.get(key))
                if value is None:
                    continue
                if not attr and unit=="m" and any(number(x.replace(",","."))==value for x in
                        re.findall(r"(\d+(?:[.,]\d+)?)\s*(?:см|cm)\b",description,re.I)):
                    flag("check_m_vs_cm",threshold=value,unit="m",described_cm=value,bound=key)
                if not attr and unit in ("W","Вт"):
                    limits=re.search(r"(\d+)\s*[-–—]\s*(\d+)\s*(?:Вт|W)\b",description,re.I)
                    if limits and value not in (number(limits[1]),number(limits[2])):
                        flag("check_power_limits",threshold=value,unit="W",bound=key,
                             described_w=[number(limits[1]),number(limits[2])])
    return dict(checks=findings,writes=[dict(entity_id=e,command=c) for e,c in sorted(writes)],
                trials=trials,simple_triggers=triggers,
                unconditional=not rule.get("conditions",rule.get("condition")))


def event_time(x):
    if isinstance(x,str):
        try:
            d=datetime.fromisoformat(x)
            if d.tzinfo:
                return d.timestamp()
        except (ValueError,OverflowError,OSError):
            pass


class Review:
    def __init__(self):
        self.versions={}
        self.changes=[]
        self.changes_seen=0
        self.signals={}
        self.launches=deque(maxlen=2000)
        self.calls=deque(maxlen=2000)
        self.transitions=deque(maxlen=10000)
        self.segment=0
        self.limited=set()
        self.zha_seen={}
        self.reports={}
        self.zha_advances=defaultdict(int)

    def snapshot(self,t,src,obj):
        if src=="states" and isinstance(obj,list):
            for v in obj:
                uid=v.get("entity_id") if isinstance(v,dict) else None
                if not isinstance(uid,str) or not uid.startswith("sensor."):
                    continue
                if uid not in self.reports and len(self.reports)>=3000:
                    self.limited.add("reports")
                    continue
                info=self.reports.setdefault(uid,dict(count=0,same=0))
                stamp=event_time(v.get("last_reported"))
                if stamp is not None and info.get("last") is not None and stamp>info["last"]:
                    info["count"]+=1
                    if v.get("state")==info["value"]:
                        info["same"]+=1
                info.update(last=stamp,value=v.get("state"))
        if src=="zigbee" and isinstance(obj,list):
            previous=self.zha_seen
            self.zha_seen={v["device_reg_id"]:v.get("last_seen") for v in obj
                           if isinstance(v,dict) and isinstance(v.get("device_reg_id"),str)}
            for device,seen in self.zha_seen.items():
                a=event_time(previous.get(device)) or number(previous.get(device))
                b=event_time(seen) or number(seen)
                if a and b and b>a:
                    self.zha_advances[device]+=1
        if src!="yaml" or not isinstance(obj,dict):
            return
        current={k:hashlib.sha256(v["yaml"].encode()).hexdigest()
                 for k,v in obj.items() if isinstance(v,dict) and isinstance(v.get("yaml"),str)}
        if self.versions:
            for name in sorted(current.keys() & self.versions.keys()):
                if self.versions[name]!=current[name]:
                    self.changes_seen+=1
                    if len(self.changes)<100:
                        self.changes.append(dict(file=name,observed=t))
        self.versions=current

    def append(self,which,row):
        target=getattr(self,which)
        if len(target)==target.maxlen:
            self.limited.add(which)
        target.append(row)

    def event(self,t,kind,body,seq,broken):
        if broken:
            self.segment+=1
        data=body.get("data")
        if not isinstance(data,dict):
            return
        ctx=body.get("context")
        context=ctx.get("id") if isinstance(ctx,dict) else None
        context=context if isinstance(context,str) and 0<len(context)<=128 else None
        uid=data.get("entity_id")
        if kind=="call_service" and data.get("service") in ("turn_on","turn_off"):
            target=data.get("service_data")
            if isinstance(target,dict):
                for name in items(target.get("entity_id"))[:32]:
                    if isinstance(name,str) and ENTITY.fullmatch(name):
                        self.append("calls",(self.segment,t,seq,name,data["service"][5:],context))
            return
        if not isinstance(uid,str) or not ENTITY.fullmatch(uid):
            return
        if kind=="automation_triggered":
            self.append("launches",(self.segment,t,seq,uid,context))
        if kind!="state_changed":
            return
        if any(data.get(k) is not None and not isinstance(data[k],dict) for k in ("old_state","new_state")):
            self.limited.add("masked_state")
            return
        old=(data.get("old_state") or {}).get("state")
        new=(data.get("new_state") or {}).get("state")
        if old==new or not isinstance(new,str):
            return
        if new in ("on","off") or old in ("on","off"):
            self.append("transitions",(self.segment,t,seq,uid,old if old in ("on","off") else None,
                                       new if new in ("on","off") else None,context))
        if uid.startswith("sensor."):
            if uid not in self.signals and len(self.signals)>=3000:
                self.limited.add("signals")
                return
            signal=self.signals.setdefault(uid,dict(n=0,steps=deque(maxlen=64),samples=deque(maxlen=64)))
            if signal.get("segment")!=self.segment or new in ("unknown","unavailable") or old in ("unknown","unavailable",None):
                signal["steps"].clear()
                signal["samples"].clear()
                signal["evicted_seq"]=seq if new in ("unknown","unavailable") or old in ("unknown","unavailable",None) else 0
                signal["last"]=None
            signal["segment"]=self.segment
            if new in ("unknown","unavailable"):
                return
            if signal.get("last") is not None and t>signal["last"]:
                signal["steps"].append(t-signal["last"])
            signal["last"]=t
            signal["n"]+=1
            v=number(new)
            if v is not None:
                if len(signal["samples"])==signal["samples"].maxlen:
                    signal["evicted_seq"]=signal["samples"][0][1]
                signal["samples"].append((t,seq,v))

    def channels(self,states,registry,end):
        seen={r.get("device_id"):e for e,r in registry.items()
              if e.endswith("_last_seen") and r.get("device_id") and e in states}
        rows=[]
        for uid,v in states.items():
            attrs=v.get("attributes") or {}
            cls=attrs.get("device_class")
            if not uid.startswith("sensor.") or not (uid.endswith("_last_seen") or cls in
                    ("temperature","humidity","pressure","atmospheric_pressure","carbon_dioxide","power")):
                continue
            if len(rows)>=1500:
                self.limited.add("channels")
                break
            s=self.signals.get(uid,{})
            row=dict(entity_id=uid,changes=s.get("n",0),flags=[])
            info=self.reports.get(uid,{})
            row.update(report_advances=info.get("count",0),same_value_advances=info.get("same",0))
            device=registry.get(uid,{}).get("device_id")
            last=seen.get(device)
            row["device_seen_changes"]=self.signals.get(last,{}).get("n",0)
            row["zha_seen_advances"]=self.zha_advances.get(device,0)
            if v.get("state") in ("unavailable","unknown",None):
                row["evidence"]="no_value"
            elif row["changes"]:
                row["evidence"]="value_activity"
            elif row["same_value_advances"]:
                row["evidence"]="ha_report_only"
            elif row["device_seen_changes"] or row["zha_seen_advances"]:
                row["evidence"]="device_only"
            else:
                row["evidence"]="insufficient"
            zha=self.zha_seen.get(device)
            if zha is not None:
                stamp=event_time(zha) or number(zha)
                if stamp and 946684800<stamp<4102444800:
                    row["zha_seen_age_s"]=round(end-stamp,2)
            for key,raw in (("ha_report",v.get("last_reported")),("change",v.get("last_changed")),
                            ("device_seen",states.get(last,{}).get("state"))):
                ts=event_time(raw)
                if ts is not None:
                    row[key+"_age_s"]=round(end-ts,2)
                    if ts>end+1:
                        row["flags"].append("clock")
            val=number(v.get("state"))
            if val is not None:
                if cls in ("pressure","atmospheric_pressure") and val<=0:
                    row["flags"].append("check_pressure")
                if cls=="humidity" and (val<=0 or val>100):
                    row["flags"].append("check_humidity")
            steps=list(s.get("steps",[]))
            if len(steps)>=4:
                row["change_median_s"]=round(median(steps),3)
                row["change_p95_s"]=round(sorted(steps)[math.ceil(.95*len(steps))-1],3)
                if uid.endswith("_last_seen") and len(steps)>=16:
                    half=len(steps)//2
                    before,after=median(steps[:half]),median(steps[half:])
                    if after>2*before:
                        row["flags"].append("slower_last_seen")
                        row["interval_ratio"]=round(after/before,2)
            rows.append(row)
        return rows

    def result(self,links,states,registry,end,windows=()):
        writers=defaultdict(list)
        dependencies=defaultdict(set)
        for obj in links["objects"]:
            source=obj["source"]
            if obj.get("source_state")!="on" or not isinstance(source,str) or not source.startswith("automation."):
                continue
            for ref in obj["references"]:
                if ref["enabled_roles"]:
                    dependencies[ref["entity_id"]].add(source)
            for write in obj.get("writes",[]):
                writers[write["entity_id"]].append([source,write["command"]])
        links["shared_targets"]=[dict(entity_id=e,writers=w) for e,w in writers.items()
                                 if len({r[0] for r in w})>1]
        links["affected_rules"]=[dict(entity_id=e,sources=sorted(names)) for e,names in dependencies.items()
                                  if states.get(e,{}).get("state") in ("unavailable","unknown") or
                                  (e not in states and e not in registry)]
        origins={}
        for seg,t,seq,name,ctx in self.launches:
            if ctx:
                origins[seg,ctx]=(t,seq,name)
        by_entity=defaultdict(list)
        expected=[dict(source=row["source"],trigger_seq=row["trigger_seq"],
                       nearby_launch_seq=row.get("launch_seq")) for row in windows if row.get("simple")]
        if len(expected)>300:
            self.limited.add("expectations")
            expected=expected[:300]
        for seg,t,seq,uid,old,new,ctx in self.transitions:
            by_entity[seg,uid].append((t,seq,new,ctx))
        power=defaultdict(list)
        for name,v in states.items():
            attrs=v.get("attributes") or {}
            device=registry.get(name,{}).get("device_id")
            if device and attrs.get("device_class")=="power" and attrs.get("unit_of_measurement") in ("W","Вт"):
                power[device].append(name)
        commands=[]
        last_commands={}
        conflicts=[]
        for seg,t,seq,uid,want,ctx in list(self.calls)[-300:]:
            row=dict(entity_id=uid,command_seq=seq,requested=want)
            origin=origins.get((seg,ctx))
            if origin and origin[1]<seq:
                row.update(launch_seq=origin[1],source=origin[2])
            prior=last_commands.get((seg,uid))
            if prior:
                pt,p=prior
                if t-pt<=30 and want!=p["requested"]:
                    conflicts.append(dict(entity_id=uid,first_seq=p["command_seq"],second_seq=seq,
                            delta_s=round(t-pt,3),different_rules=bool(p.get("source") and row.get("source")
                                                       and p["source"]!=row["source"])))
                for key in ("state","power"):
                    if p.get(key+"_seq",0)>seq:
                        p["intervening_command"]=True
            last_commands[seg,uid]=(t,row)
            states_seen=by_entity[seg,uid]
            i=bisect_left(states_seen,(t,seq))
            if i<len(states_seen):
                at,n,value,context=states_seen[i]
                if at-t<=30 and value==want:
                    row.update(state_seq=n,state_delay_s=round(at-t,3),
                               same_context=bool(ctx and ctx==context))
            meters=power.get(registry.get(uid,{}).get("device_id"),[])
            if len(meters)==1:
                signal=self.signals.get(meters[0],{})
                if signal.get("segment")==seg and signal.get("evicted_seq",0)<=seq:
                    for at,n,value in signal["samples"]:
                        if seq<n and 0<=at-t<=120:
                            row.update(meter=meters[0],power_seq=n,power_w=value,
                                       sample_delay_s=round(at-t,3))
                            break
            commands.append(row)
        if len(self.calls)>300:
            self.limited.add("commands")
        return dict(channels=self.channels(states,registry,end),command_evidence=commands,opposite_commands=conflicts,
                    simple_trigger_windows=expected, yaml_changes=self.changes,
                    yaml_changes_seen=self.changes_seen,limited=sorted(self.limited))
