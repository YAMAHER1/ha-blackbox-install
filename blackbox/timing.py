"""Conservative replay of selected HA triggers, in recorder time. Never evaluate Jinja."""
from collections import Counter, defaultdict
from datetime import datetime
import math
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
if __package__:
    from .review import enabled, items, number, seconds, targets
    from .ha_traces import ref
else:
    from review import enabled, items, number, seconds, targets
    from ha_traces import ref

if __package__:
    from .observation import GESTURE,ieee_id
    from .z2m import network_ref
else:
    from observation import GESTURE,ieee_id
    from z2m import network_ref

BINARY = {"occupied":"on", "not_occupied":"off", "turned_on":"on", "turned_off":"off",
          "motion":"on", "no_motion":"off", "opened":"on", "not_opened":"off",
          "moist":"on", "not_moist":"off", "detected":"on", "not_detected":"off"}


def literal(v):
    return isinstance(v,str) and "{" not in v and len(v)<=255


def value(obj,attr=None):
    if not isinstance(obj,dict):
        return None
    if attr is None:
        return obj.get("state")
    attrs=obj.get("attributes")
    return attrs.get(attr) if isinstance(attr,str) and isinstance(attrs,dict) else None


def inside(v,rule):
    n=number(v)
    if n is None or isinstance(v,bool) or "value_template" in rule:
        return None
    checks=[]
    for key in ("above","below"):
        if key in rule:
            limit=number(rule[key])
            if limit is None:
                return None
            checks.append(n>limit if key=="above" else n<limit)
    return all(checks) if checks else None


def evaluate(conditions,states,op="and",depth=0,budget=None):
    """Three-valued logic. Unsupported expressions never become permission."""
    if depth>6 or len(items(conditions))>32:
        return None
    if budget is None:
        budget=[128]
    answers=[]
    for part in items(conditions):
        budget[0]-=1
        if budget[0]<0:
            return None
        if not isinstance(part,dict):
            answers.append(None)
            continue
        if not enabled(part):
            if part.get("enabled") not in ("false","no","off","0"):
                answers.append(None)
            continue
        kind=part.get("condition")
        if kind in ("and","or","not"):
            answers.append(evaluate(part.get("conditions"),states,kind,depth+1,budget))
            continue
        name=part.get("entity_id")
        if not literal(name) or "for" in part or "value_template" in part:
            answers.append(None)
            continue
        v=value(states.get(name),part.get("attribute"))
        desired=items(part.get("state"))
        if v is None or v in ("unknown","unavailable"):
            answers.append(None)
        elif kind=="state" and desired and all(literal(a) for a in desired):
            answers.append(v in desired)
        elif kind=="numeric_state":
            answers.append(inside(v,part))
        else:
            answers.append(None)
    if op=="and":
        return False if False in answers else None if None in answers else True
    result=True if True in answers else None if None in answers else False
    return not result if op=="not" and result is not None else result


def clock_match(trigger,dt):
    if "at" in trigger:
        return dt.strftime("%H:%M:%S")==trigger["at"]
    for field,n in (("hours",dt.hour),("minutes",dt.minute)):
        v=trigger.get(field,"0" if field=="minutes" else "*")
        if v=="*":
            continue
        if v.startswith("/"):
            if n%int(v[1:]):
                return False
        elif int(v)!=n:
            return False
    return True


def clock_spec(kind,node):
    if kind=="time" and literal(node.get("at")):
        at=node["at"]
        if re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d(?::00)?",at) and "weekday" not in node:
            return {"at":at[:5]+":00"}
    if kind!="time_pattern" or node.get("seconds","0") not in ("0","00") or not ("minutes" in node or "hours" in node):
        return
    spec={}
    for key,limit in (("hours",24),("minutes",60)):
        if key not in node:
            continue
        v=node[key]
        if v!="*" and (not literal(v) or not re.fullmatch(r"/?\d{1,2}",v) or
                        (v.startswith("/") and not 0<int(v[1:])<=limit) or
                        (not v.startswith("/") and int(v)>=limit)):
            return
        spec[key]=v
    return spec


class Timing:
    def __init__(self,states,start,zone,changed=False):
        self.states=dict(states or {})
        self.start=start
        self.changed=changed
        self.prev=None
        self.segment=0
        self.watch=defaultdict(list)
        self.clocks=[]
        self.scope={}
        self.pending={}
        self.cancelled=Counter()
        self.awaiting=defaultdict(list)
        self.rows=[]
        self.counts=Counter()
        self.limited=False
        self.expanded=0
        self.rules={}
        self.buttons=defaultdict(list)
        self.button_devices=None
        self.gesture_sources=set()
        try:
            self.zone=ZoneInfo(zone) if isinstance(zone,str) else None
        except (ValueError,ZoneInfoNotFoundError):
            self.zone=None

    def rule(self,node,name,by_id,registry):
        if not isinstance(name,str) or not name.startswith("automation.") or not enabled(node):
            return
        if len(self.scope)>=1500:
            self.limited=True
            return
        if isinstance(node.get("id"),str):
            self.rules[ref("automation."+node["id"])]=name
        mode=node.get("mode","single")
        scope=self.scope[name]=dict(supported=0,unsupported=0,disabled=0,
                                    mode=mode if mode in ("single","restart","parallel","queued") else "unknown")
        maximum=node.get("max",10)
        if isinstance(maximum,str) and maximum.isdigit() and len(maximum)<=5:
            maximum=int(maximum)
        scope["capacity"]=1 if mode=="single" else maximum if mode in ("queued","parallel") and type(maximum) is int and maximum>0 else None
        scope["initial"]=value(self.states.get(name))
        scope["transitions"]=[]
        conditions=node.get("conditions",node.get("condition",[]))
        for index,tr in enumerate(items(node.get("triggers",node.get("trigger")))):
            if self.expanded>=4000 or index>=128:
                self.limited=True
                break
            if not enabled(tr):
                scope["disabled" if isinstance(tr,dict) and tr.get("enabled")=="false" else "unsupported"]+=1
                continue
            kind=tr.get("trigger",tr.get("platform"))
            spec=dict(name=name,index=index,conditions=conditions,kind=kind)
            if kind in ("time","time_pattern"):
                clock=clock_spec(kind,tr)
                if self.zone and clock and len(self.clocks)<128:
                    self.clocks.append((clock,spec))
                    scope["supported"]+=1
                else:
                    scope["unsupported"]+=1
                continue
            if kind=="sun" and tr.get("event") in ("sunrise","sunset") and seconds(tr.get("offset","0"))==0:
                tr={"entity_id":"sun.sun","to":"above_horizon" if tr["event"]=="sunrise" else "below_horizon"}
            elif kind=="device":
                key=tr.get("type")
                if (tr.get("domain")=="mqtt" and key=="action" and isinstance(tr.get("subtype"),str)
                        and GESTURE.fullmatch(tr["subtype"]) and isinstance(tr.get("device_id"),str)):
                    if self.button_devices is None:
                        self.button_devices=defaultdict(set)
                        self.button_ids=defaultdict(set)
                        for row in registry.values():
                            addr=ieee_id(row)
                            did=row.get("device_id")
                            if addr and isinstance(did,str):
                                self.button_devices[did].add(addr)
                                for token in ("_battery_","_action_","_linkquality_","_last_seen_"):
                                    if row["unique_id"].startswith(addr+token):
                                        self.gesture_sources.add((did,network_ref(row["unique_id"][len(addr+token):])))
                                self.button_ids[addr].add(did)
                    addresses=self.button_devices.get(tr["device_id"],set())
                    if len(addresses)==1:
                        addr=next(iter(addresses))
                        if len(self.button_ids[addr])==1:
                            spec["kind"]="mqtt_action"
                            self.buttons[addr,tr["subtype"]].append((spec,tr["device_id"]))
                            self.expanded+=1
                            scope["gesture_triggers"]=scope.get("gesture_triggers",0)+1
                            scope["unsupported"]+=1
                            continue
                if isinstance(key,str) and key in BINARY:
                    tr=dict(tr,to=BINARY[key])
                elif key!="changed_states":
                    scope["unsupported"]+=1
                    continue
            elif kind not in ("state","numeric_state"):
                scope["unsupported"]+=1
                continue
            delay=seconds(tr.get("for",0))
            if (delay is None or not 0<=delay<=259200 or "value_template" in tr
                    or any(k in tr for k in ("not_from","not_to"))
                    or ("attribute" in tr and not literal(tr["attribute"]))
                    or any(not literal(v) for key in ("from","to") for v in items(tr.get(key)))
                    or (kind=="numeric_state" and inside(0,tr) is None)):
                scope["unsupported"]+=1
                continue
            spec.update(tr=tr,delay=delay,simple=bool(kind=="state" and not conditions
                       and "for" not in tr and "attribute" not in tr and tr.get("to") in ("on","off")))
            names=[]
            for uid in targets(tr,by_id,registry):
                if len(names)>=128 or self.expanded>=4000:
                    self.limited=True
                    break
                self.watch[uid].append(spec)
                self.expanded+=1
                names.append(uid)
            scope["supported" if names else "unsupported"]+=1

    def outcome(self,row,label):
        row["status"]=label
        self.counts[label]+=1

    def expect(self,spec,t,seq,ctx):
        name=spec["name"]
        state=value(self.states.get(name))
        if state=="off":
            self.counts["disabled_at_trigger"]+=1
            return
        if len(self.rows)>=1500:
            self.limited=True
            return
        row=dict(source=name,trigger=spec["index"],kind=spec["kind"],due=t,trigger_seq=seq,
                 segment=self.segment,enabled=state=="on")
        observed=self.states.get(name)
        attrs=observed.get("attributes") if isinstance(observed,dict) else None
        current=attrs.get("current") if isinstance(attrs,dict) else None
        cap=self.scope.get(name,{}).get("capacity")
        if type(current) is int and current>=0:
            row.update(running=current,at_capacity=bool(cap and current>=cap))
        if spec.get("simple"):
            row["simple"]=True
        self.rows.append(row)
        allowed=evaluate(spec["conditions"],self.states)
        row["condition"]=allowed
        if allowed is False:
            self.outcome(row,"condition_false")
        else:
            self.awaiting[name].append((row,ctx))

    def advance(self,t,broken=False):
        if broken:
            self.segment+=1
            self.cancelled["gap"]+=len(self.pending)
            self.pending.clear()
            for group in self.awaiting.values():
                for row,_ in group:
                    self.outcome(row,"gap")
            self.awaiting.clear()
            self.states.clear()
        if self.prev is not None and not broken:
            if self.clocks:
                tick=(math.floor(self.prev/60)+1)*60
                if tick<=t and t-self.prev<=65:
                    while tick<=t:
                        dt=datetime.fromtimestamp(tick,self.zone)
                        for clock,spec in self.clocks:
                            if clock_match(clock,dt):
                                self.expect(spec,tick,None,None)
                        tick+=60
            for key,(due,spec,seq,ctx) in list(self.pending.items()):
                if due<=t:
                    self.expect(spec,due,seq,ctx)
                    del self.pending[key]
        self.prev=t

    def event(self,t,kind,body,seq,broken):
        self.advance(t,broken)
        if kind=="z2m_gesture":
            key=(body.get("address"),body.get("action"))
            if all(isinstance(s,str) for s in key):
                for spec,device in self.buttons.get(key,()):
                    if (device,body.get("network_ref")) not in self.gesture_sources:
                        continue
                    if not spec.get("seen"):
                        spec["seen"]=True
                        scope=self.scope[spec["name"]]
                        scope["unsupported"]-=1
                        scope["supported"]+=1
                    self.expect(spec,t,seq,None)
            return
        data=body.get("data") or {}
        if not isinstance(data,dict):
            return
        uid=data.get("entity_id")
        # A HA reload tears down in-memory 'for' timers. Without a target
        # the previous trigger definition can no longer be replayed reliably.
        reload_event = kind=="automation_reloaded"
        new=data.get("new_state")
        disabled=(kind=="state_changed" and isinstance(uid,str) and uid.startswith("automation.")
                  and (not isinstance(new,dict) or new.get("state")!="on"))
        if kind=="state_changed" and isinstance(uid,str) and uid in self.scope and value(data.get("old_state"))!=value(new):
            history=self.scope[uid]["transitions"]
            if len(history)<64:
                history.append(dict(at=t,seq=seq,state=value(new)))
            else:
                self.limited=True
        if reload_event or disabled:
            targets=[uid] if isinstance(uid,str) else uid if isinstance(uid,list) else []
            for key in list(self.pending):
                if not targets or key[0] in targets:
                    del self.pending[key]
                    self.cancelled["reload" if reload_event else "disabled_or_removed"]+=1
        if not isinstance(uid,str):
            return
        ctx=body.get("context")
        ctx=ctx if isinstance(ctx,dict) else {}
        if kind=="automation_triggered":
            group=self.awaiting.get(uid,[])
            for direct in (True,False):
                for i in range(len(group)-1,-1,-1):
                    row,parent=group[i]
                    if t-row["due"]>5:
                        break
                    if direct and not (parent and parent in (ctx.get("id"),ctx.get("parent_id"))):
                        continue
                    group.pop(i)
                    row["launch_seq"]=seq
                    self.outcome(row,"context" if direct else "time_only")
                    return
            return
        if kind!="state_changed":
            return
        old,new=data.get("old_state"),data.get("new_state")
        if uid in self.states or len(self.states)<30000:
            self.states[uid]=new
        else:
            self.limited=True
        for spec in self.watch.get(uid,()):
            tr=spec["tr"]
            attr=tr.get("attribute")
            a,b=value(old,attr),value(new,attr)
            key=(spec["name"],spec["index"],uid)
            if spec["kind"]=="numeric_state":
                before,after=inside(a,tr),inside(b,tr)
                if after is not True:
                    if self.pending.pop(key,None):
                        self.cancelled["state_changed"]+=1
                if before is not False or after is not True:
                    continue
            else:
                if a!=b:
                    if self.pending.pop(key,None):
                        self.cancelled["state_changed"]+=1
                if b is None or (a==b and (attr or "from" in tr or "to" in tr or spec["kind"]=="device")):
                    continue
                if any(tr.get(k) is not None and v not in items(tr[k]) for k,v in (("from",a),("to",b))):
                    continue
            if spec["delay"]:
                if value(self.states.get(spec["name"]))=="off":
                    self.counts["disabled_at_trigger"]+=1
                    continue
                if key not in self.pending:
                    self.pending[key]=(t+spec["delay"],spec,seq,ctx.get("id"))
            else:
                self.expect(spec,t,seq,ctx.get("id"))

    def finish(self,end,links):
        for group in self.awaiting.values():
            for row,_ in group:
                if self.prev is None or self.prev<row["due"]+5:
                    self.outcome(row,"edge")
                elif not row["enabled"] or self.changed or row["condition"] is None:
                    self.outcome(row,"uncertain")
                elif row.get("at_capacity"):
                    self.outcome(row,"capacity_observed")
                elif row["kind"]=="mqtt_action":
                    self.outcome(row,"uncertain")
                else:
                    self.outcome(row,"no_launch_observed")
        enabled_now={obj["source"] for obj in links["objects"] if obj["source_state"]=="on" and isinstance(obj["source"],str)}
        for name,scope in self.scope.items():
            scope["on_at_end"]=name in enabled_now
        return dict(rules=self.scope,active=len(enabled_now & self.scope.keys()),
                    supported_active=sum(bool(r["supported"]) and r["on_at_end"] for r in self.scope.values()),
                    windows=self.rows,counts=dict(self.counts),limited=self.limited,config_changed=self.changed,
                    cancelled_holds=dict(self.cancelled),unfinished_holds=len(self.pending))
