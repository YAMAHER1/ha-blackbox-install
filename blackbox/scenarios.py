"""Bounded checks over BaseLoader structures. No template execution or device I/O."""
from collections import defaultdict
import re
if __package__:
    from .review import items,enabled,command,number,seconds,targets
    from .findings import components
    from .timing import BINARY
else:
    from review import items,enabled,command,number,seconds,targets
    from findings import components
    from timing import BINARY


def literal_checks(parts,ids,registry):
    """Check only conjunctions with literal attributes."""
    bounds=defaultdict(list)
    values=defaultdict(list)
    for part in items(parts)[:64]:
        if not enabled(part) or any(k in part for k in ("value_template","match","attribute")):
            continue
        for uid in targets(part,ids,registry):
            if part.get("condition")=="numeric_state":
                bounds[uid].append((number(part.get("above")),number(part.get("below"))))
            if part.get("condition")=="state" and isinstance(part.get("state"),str) and "{" not in part["state"]:
                values[uid].append(part["state"])
    for k,pairs in bounds.items():
        lo=[a for a,_ in pairs if a is not None]
        hi=[b for _,b in pairs if b is not None]
        if lo and hi and max(lo)>=min(hi):
            yield dict(code="empty_range",entity_id=k)
    for k,states in values.items():
        if len(set(states))>1:
            yield dict(code="opposite_states",entity_id=k)


def inspect_rule(node,ids,registry,trials):
    triggers=items(node.get("triggers",node.get("trigger")))
    conditions=node.get("conditions",node.get("condition"))
    actions=items(node.get("actions",node.get("action")))
    flags=list(literal_checks(conditions,ids,registry))
    edges=[]
    inputs=[]
    notes=[]
    if not any(enabled(t) for t in triggers):
        flags.append(dict(code="no_trigger"))
    if actions and not any(enabled(a) for a in actions):
        flags.append(dict(code="disabled_actions"))
    for tr in triggers[:128]:
        if not enabled(tr):
            continue
        kind=tr.get("trigger",tr.get("platform"))
        for uid in targets(tr,ids,registry):
            if len(inputs)>=128:
                break
            inputs.append(uid)
            if kind not in ("state","device"):
                continue
            to=tr.get("to") if kind=="state" else BINARY.get(str(tr.get("type")))
            if uid.startswith("input_button.") and to in ("on","off"):
                flags.append(dict(code="button_timestamp",entity_id=uid))
            if kind=="state" and not any(k in tr for k in ("to","from","attribute","not_to","not_from","for")):
                flags.append(dict(code="attribute_wake",entity_id=uid))
            if ("attribute" in tr or "not_from" in tr or "not_to" in tr or
                    (kind=="device" and not to) or any(not isinstance(x,str) or "{" in x
                    for x in items(to)+items(tr.get("from")))):
                continue
            for state,old in (("on","off"),("off","on")):
                if ((to is None or state in items(to)) and
                        ("from" not in tr or old in items(tr["from"]))):
                    edges.append((uid,state,seconds(tr.get("for",0))))
    top=[]
    for i,step in enumerate(actions[:128]):
        if not enabled(step):
            continue
        if "repeat" in step and not trials:
            flags.append(dict(code="repeat_unmodelled"))
        service=step.get("action",step.get("service",""))
        if service=="input_button.turn_off":
            flags.append(dict(code="button_service"))
        if command(step):
            for uid in targets(step,ids,registry):
                top.append(dict(step=i,entity_id=uid,command=command(step)))
        if isinstance(service,str) and service.startswith(("notify.","telegram_bot.","media_player.")):
            notes.append(i)
    for w in top:
        if w["command"]=="turn_off" and any(n<w["step"] and
                actions[n].get("continue_on_error","false")!="true" for n in notes):
            flags.append(dict(code="notify_before_off",entity_id=w["entity_id"]))
    more,services=branches(actions,ids,registry)
    flags.extend(more)
    trials_out=[]
    for test in trials:
        path=test["path"]
        trial=dict(target=test["entity_id"],path=path,steps_on=test["on_s"],
                   steps_off=test["off_s"],faults=test["cases"],
                   permission_checked_between_starts=False,model="literal_count")
        match=re.fullmatch(r"/actions?/(\d+)/repeat/sequence/(\d+)",path)
        if match:
            a,b=map(int,match.groups())
            outer=actions[a]["repeat"]
            seq=items(outer["sequence"])
            before=seq[:b]
            after=seq[b+1:]
            cond=items(outer.get("while"))
            if len(cond)==1 and enabled(cond[0]) and cond[0].get("condition")=="state":
                guard=cond[0]
                ids0=list(targets(guard,ids,registry))
                if len(ids0)==1:
                    trial.update(while_input=ids0[0],while_state=guard.get("state"))
                    def assignments(step):
                        return isinstance(step,dict) and set(step)=={"variables"}
                    def optional_notice(s):
                        return (isinstance(s,dict) and "if" in s and set(s)<= {"if","then"} and
                                all(assignments(v) or (isinstance(v,dict) and
                                    str(v.get("action","")).startswith(("telegram_bot.","notify.")))
                                    for v in items(s.get("then"))))
                    if all(assignments(v) for v in before) and all(assignments(v) or optional_notice(v) for v in after):
                        trial.update(model="while_count",possible_next_s=test["duration_s"]+test["on_s"][0],
                                     pause_s=test["duration_s"]+test["on_s"][0]-test["off_s"][-1])
                        flags.append(dict(code="outer_restart",entity_id=test["entity_id"]))
        trial["second_trigger"]=interleave(node.get("mode","single"),trial)
        trial["assumptions"]=["no aborting service error","no independent interlock","literal inner sequence"]
        trials_out.append(trial)
    return dict(flags=flags[:128],services=services,edges=edges[:256],inputs=inputs[:128],ordered=top[:128],
                notices=notes,simulations=trials_out)


def feedback(objects,active):
    """Check the direction of the state change, not merely the referenced name."""
    entries=defaultdict(list)
    writers=defaultdict(list)
    graph=defaultdict(set)
    limits=25000
    for name in sorted(active):
        obj=objects[name]
        for uid,value,hold in obj["model"]["edges"]:
            entries[uid,value].append((name,hold))
        for w in obj.get("writes",()):
            writers[w["entity_id"]].append((name,w["command"]))
    edges=[]
    for uid,group in writers.items():
        for name,verb in group:
            for value in (("on","off") if verb=="toggle" else [verb[5:]]):
                for dest,delay in entries.get((uid,value),()):
                    if limits<=0:
                        return writers,edges[:1500],[],True
                    limits-=1
                    graph[name].add(dest)
                    edges.append(dict(sender=name,receiver=dest,entity_id=uid,state=value,hold_s=delay))
    return writers,edges[:1500],list(components(graph))[:100],len(edges)>1500


def fault_matrix(trial,objects,group):
    """Join direct OFF rules to the first ON/OFF schedule. Outcomes are conditional."""
    target=trial["target"]
    ons,offs=trial["steps_on"],trial["steps_off"]
    cases=[]
    for name,verb in group[:80]:
        if verb!="turn_off":
            continue
        model=objects[name]["model"]
        direct=next((x for x in model["ordered"] if x["entity_id"]==target and x["command"]=="turn_off"),None)
        if not direct:
            continue
        for uid,state,hold in model["edges"]:
            if uid==target and state=="on" and hold is not None and ons[0]+hold<offs[0]:
                cases.append(dict(fault="guard_fires",guard=name,if_conditions_pass=True,
                                  requested_stop_s=ons[0]+hold,next_scheduled_on_s=ons[1]))
        if target not in model["inputs"] and model["inputs"]:
            cases.append(dict(fault="guard_input_unavailable",guard=name,inputs=model["inputs"],
                              stop_from_this_input="unconfirmed",next_scheduled_on_s=ons[1]))
    return cases[:80]


def observed_chains(review):
    """Follow HA parent contexts, bounded to one segment. Frequency alone proves nothing."""
    launches={(s,c):(seq,n) for s,t,seq,n,c in review.launches if c}
    writes={(s,c,e,v) for s,t,seq,e,v,c in review.calls if c}
    changes={seq:(s,c,e,v) for s,t,seq,e,old,v,c in review.transitions if c and (s,c,e,v) in writes}
    return launches,changes


def branches(steps,ids,registry):
    """Bounded traversal, with literal conjunctions and no execution of Jinja."""
    stack=[steps]
    visited=set()
    flags=[]
    services=set()
    budget=2048
    while stack and len(flags)<60 and budget:
        step=stack.pop()
        budget-=1
        if id(step) in visited:
            continue
        visited.add(id(step))
        if isinstance(step,list):
            stack.extend(step[:128])
            for i,current in enumerate(step[1:128],1):
                prev=step[i-1]
                if (enabled(prev) and "delay" in prev and enabled(current) and
                        command(current)=="turn_on"):
                    flags.append(dict(code="after_delay"))
            continue
        if not enabled(step):
            continue
        service=step.get("action",step.get("service"))
        if isinstance(service,str) and re.fullmatch(r"[a-z0-9_]+\.[a-z0-9_]+",service):
            services.add(service)
        choices=items(step.get("choose"))[:64]
        prior=set()
        for option in choices:
            if not enabled(option):
                continue
            parts=items(option.get("conditions"))
            flags.extend(literal_checks(parts,ids,registry))
            if parts and all(enabled(x) and x.get("condition")=="state" and
                             isinstance(x.get("entity_id"),str) and isinstance(x.get("state"),str) and
                             set(x)<= {"condition","entity_id","state","alias"} and
                             "{" not in x["state"] for x in parts):
                signature=tuple(sorted((x["entity_id"],x["state"]) for x in parts))
                if signature in prior:
                    flags.append(dict(code="duplicate_choice"))
                prior.add(signature)
        for key in ("sequence","if","else","then","choose","default","repeat","parallel"):
            if key in step:
                stack.append(step[key])
    if not budget or stack:
        flags.append(dict(code="limit"))
    return flags[:64],sorted(services)


def interleave(mode,trial):
    """Inject a second trigger halfway through operation, with conditions assumed true."""
    first=trial["steps_on"][0]
    off=trial["steps_off"][0]
    at=(first+off)/2
    result=dict(trigger_at_s=at,assumes="same conditions true and free slot")
    if mode=="single":
        result.update(effect="ignored",next_off_s=off)
    elif mode=="restart":
        result.update(effect="cancel_previous_schedule",next_off_s=at+off)
    elif mode=="queued":
        result.update(effect="after_completion_only",next_off_s=off)
    elif mode=="parallel":
        result.update(effect="previous_off_can_interrupt_second",next_off_s=off,
                      second_off_s=at+off)
    else:
        result.update(effect="unknown")
    return result
