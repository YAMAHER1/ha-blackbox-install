"""Cross-check local audit evidence without executing configuration or trace data."""
from collections import Counter, defaultdict
import re
if __package__:
    from .ha_traces import ref
    from .review import ENTITY
else:
    from ha_traces import ref
    from review import ENTITY


def components(edges):
    """Iterative Kosaraju for possible trigger -> writer feedback loops."""
    reverse=defaultdict(set)
    order=[]
    seen=set()
    for start in sorted(edges):
        for other in edges[start]:
            reverse[other].add(start)
        stack=[(start,False)]
        while stack:
            name,done=stack.pop()
            if done:
                order.append(name)
            elif name not in seen:
                seen.add(name)
                stack.append((name,True))
                stack.extend((v,False) for v in edges.get(name,()))
    visited=set()
    for name in reversed(order):
        if name in visited:
            continue
        group=set()
        stack=[name]
        while stack:
            v=stack.pop()
            if v in visited:
                continue
            visited.add(v)
            group.add(v)
            stack.extend(reverse[v]-visited)
        if len(group)>1 or name in edges.get(name,()):
            yield sorted(group)


def topology(links,registry):
    graph=defaultdict(set)
    paths=[]
    common=[]
    scripts={o["source"]:o for o in links["objects"] if isinstance(o["source"],str)
             and o["source"].startswith("script.")}
    budget=30000
    for o in links["objects"]:
        name=o["source"]
        if not isinstance(name,str) or not name.startswith("automation.") or o["source_state"]!="on":
            continue
        queue=[o]
        seen=set()
        shared=defaultdict(set)
        while queue and budget>0:
            obj=queue.pop()
            origin=obj["source"]
            if origin in seen:
                continue
            seen.add(origin)
            for r in obj["references"]:
                budget-=1
                if budget<0:
                    break
                uid=r["entity_id"]
                roles=r["enabled_roles"]
                if "trigger" in roles:
                    graph[uid].add(name)
                if "trigger" in roles or "condition" in roles:
                    entry=registry.get(uid,{}).get("config_entry_id")
                    if entry:
                        shared[entry].add(uid)
                if uid in scripts and ("action" in roles or "target" in roles):
                    queue.append(scripts[uid])
            for w in obj.get("writes",()):
                graph[name].add(w["entity_id"])
                if origin!=name and len(paths)<300:
                    paths.append(dict(source=name,script=origin,**w))
        for entry,inputs in shared.items():
            if len(inputs)>1 and len(common)<300:
                common.append(dict(source=name,config_entry_id=entry,inputs=sorted(inputs)[:32]))
        if budget<=0:
            break
    return dict(possible_feedback=list(components(graph))[:100],script_paths=paths,
                shared_input_entries=common,limited=budget<=0 or len(paths)>=300 or len(common)>=300)


def joint_outages(starts,registry):
    # Different physical devices, same integration entry. Do not equate time with cause.
    grouped={}
    groups=[]
    for segment,uid,seq,t in starts:
        r=registry.get(uid,{})
        device,entry=r.get("device_id"),r.get("config_entry_id")
        if not device or not entry:
            continue
        key=segment,entry
        if key not in grouped or t-grouped[key][0]>1:
            grouped[key]=(t,seq,{},entry)
            groups.append(grouped[key])
        grouped[key][2].setdefault(device,uid)
    result=[]
    prev={}
    for t,seq,members,entry in groups:
        if len(members)<2:
            continue
        row=dict(first_seq=seq,at=t,devices=len(members),examples=list(members.values())[:8],
                 config_entry_id=entry)
        known=prev.get(entry)
        if known:
            row["previous_overlap"]=round(len(known&members.keys())/len(known|members.keys()),3)
        prev[entry]=set(members)
        result.append(row)
        if len(result)>=100:
            break
    return result


def remember_run(runs,row,seq,cap=2000):
    """Keep terminal and detailed evidence when a later poll only has a header."""
    key=tuple(row.get(x) for x in ("domain","rule","run"))
    if not all(isinstance(v,str) for v in key):
        return False
    old=runs.get(key,{})
    if not old and len(runs)>=cap:
        return False
    if old and row.get("outcome")=="running" and old.get("outcome")!="running":
        return True
    new={**old,**row,"batch_seq":seq}
    if not row.get("steps") and old.get("steps"):
        new["steps"]=old["steps"]
    errors={s.get("path") for s in new.get("steps") or [] if s.get("error")}
    errors.update(old.get("step_errors",()))
    new["step_errors"]=sorted(p for p in errors if isinstance(p,str))[:48]
    if errors and not old.get("step_error_seq"):
        new["step_error_seq"]=seq
    runs[key]=new
    return True


class Findings:
    def __init__(self):
        self.traces={}
        self.reads=Counter()
        self.errors={}
        self.deltas=Counter()
        self.limited=Counter()
        self.clock={}
        self.trace_access={}
        self.first=None
        self.last=None
        self.latest_check={}
        self.trace_enabled=None

    def snapshot(self,t,src,obj):
        if src!="errors" or not isinstance(obj,list):
            return
        current={}
        for row in obj[:500]:
            if not isinstance(row,dict):
                continue
            name=row.get("name")
            first=row.get("first_occurred")
            n=row.get("count")
            if not isinstance(name,str) or not isinstance(first,(int,float)) or type(n)!=int:
                continue
            key=(name,first)
            if key in current:
                current[key]=None
            else:
                current[key]=(n,row.get("timestamp"))
        for key,item in current.items():
            prev=self.errors.get(key)
            if not item or not prev or item[0]<=prev[0]:
                continue
            last=item[1]
            if isinstance(last,(int,float)) and self.clock.get("errors",0)<last<=t:
                if len(self.deltas)<500 or key[0] in self.deltas:
                    self.deltas[key[0]]+=item[0]-prev[0]
        self.errors=current
        self.clock[src]=t

    def event(self,t,seq,kind,body):
        if kind=="checkpoint":
            for k,v in (body.get("observed") or {}).items():
                if isinstance(v,(int,float)):
                    self.latest_check[k]=v
        if kind!="trace_batch":
            return
        self.reads[body.get("state","unknown")]+=1
        self.trace_access=body.get("access",{})
        self.first=self.first or t
        self.last=t
        self.limited["omitted"]+=body.get("skipped",0)
        for row in body.get("records",[]):
            if not remember_run(self.traces,row,seq):
                self.limited["over_limit"]+=1

    def report(self,meta,summary,stats,links,registry,review,timing,starts):
        launch_by_context={ref(ctx):(seq,name) for _,_,seq,name,ctx in review.launches if ctx}
        names=dict(timing.rules)
        names.update({ref(name):name for name in registry if name.startswith("script.")})
        names.update({ref(o["source"]):o["source"] for o in links["objects"]
                      if isinstance(o["source"],str) and o["source"].startswith("script.")})
        active=[]
        for row in self.traces.values():
            if not meta["start"]<=row["start"]<=meta["end"]:
                self.limited["outside"]+=1
                continue
            row["source"]=names.get(row["rule"])
            launch=launch_by_context.get(row.get("context_ref"))
            if launch and (row["source"] is None or launch[1]==row["source"]):
                row.update(launch_seq=launch[0],source=launch[1])
            active.append(row)
        traces=dict(tail_s=round(meta["end"]-self.last,1) if self.last else None,reads=dict(self.reads),latest_access=self.trace_access,first=self.first,last=self.last,
                    enabled_at_export=self.trace_enabled,limited=dict(self.limited),
                    outcomes=dict(Counter(r["outcome"] for r in active)),runs=active)
        traces["with_step_errors"]=sum(bool(r.get("step_errors")) for r in active)
        stats["traces"]=traces
        stats["execution"]=timing.finish(meta["end"],links)
        linked={r["launch_seq"]:r for r in active if "launch_seq" in r}
        for entry in stats["execution"]["windows"]+stats["review"]["command_evidence"]:
            run=linked.get(entry.get("launch_seq"))
            if run:
                entry.update(trace_run=run["run"],trace_outcome=run["outcome"],trace_error=run["error"])
        stats["joint_outages"]=joint_outages(starts,registry)
        links["topology"]=topology(links,registry)
        summary["last_successful_reads"]=self.latest_check
        summary["error_counter_increases"]=self.deltas.most_common(100)
        trial_rows=[(o,t) for o in links["objects"] if o.get("source_state")=="on" for t in o.get("trials",[])]
        execution=stats["execution"]
        channels=stats["review"]["channels"]
        result=dict(active=execution["active"],supported=execution["supported_active"],
                    windows=len(execution["windows"]),matched=sum(execution["counts"].get(k,0) for k in ("context","time_only")),
                    no_launch=execution["counts"].get("no_launch_observed",0),
                    traces=len(active),details=sum(bool(r.get("steps")) for r in active),
                    trace_errors=sum(r["error"] or r["outcome"] in ("failed","error") for r in active),
                    step_error_runs=traces["with_step_errors"],
                    models=len(trial_rows),feedback=len(links["topology"]["possible_feedback"]),
                    conflicts=len(stats["review"]["opposite_commands"]),series=len(stats["recurrence"]["series"]),
                    channels=len(channels),channel_flags=sum(bool(r["flags"]) for r in channels),
                    device_only=sum(r["evidence"]=="device_only" for r in channels),
                    unavailable=len(summary["end_states"]["unavailable"]),unknown=len(summary["end_states"]["unknown"]))
        meta["diagnosis"]=result
        lines=["## Диагностика этого интервала","",
               f"- Включено правил с привязкой к YAML — {result['active']}. Распознано хотя бы одно условие запуска у {result['supported']}. Кандидатов на запуск — {result['windows']}.",
               f"- По контексту связано — {execution['counts'].get('context',0)}, только по времени — {execution['counts'].get('time_only',0)}. Условие ложно — {execution['counts'].get('condition_false',0)}. Запуск не найден рядом — {result['no_launch']}.",
               f"- Трасс HA с началом в окне — {len(active)}, с шагами — {result['details']}, с ошибками — {result['trace_errors']}. Успешных чтений обоих доменов — {self.reads['ok']}, частичных — {self.reads['partial']}.",
               f"- Кандидатов по общим ссылкам YAML до проверки направления — {result['feedback']}. Пар противоположных команд за 30 с — {result['conflicts']}. Короткий штатный импульс также попадёт в эту выборку.",
               f"- Каналов с активностью устройства без подтверждённых обновлений значения в HA — {result['device_only']}. Одинаковые показания допустимы.",
               f"- Одновременных потерь нескольких устройств одной записи интеграции за секунду — {len(stats['joint_outages'])}."]
        for label,n in execution["cancelled_holds"].items():
            if n:
                cause="изменения сигнала" if label=="state_changed" else "разрыва записи"
                lines.append(f"- Прервано выдержек времени из-за {cause} — {n}.")
        if self.last:
            lines.append(f"- Последняя попытка чтения трасс за {traces['tail_s']} с до конца окна. Последние запуски могли не попасть в выборку.")
        if not self.reads["ok"] and not self.reads["partial"]:
            lines.append("- **Нет успешных чтений трасс.** Проверьте trace_capture, поддержку API, доступ и время записи.")
        if execution["config_changed"] or execution["limited"] or stats["review"]["limited"] or any(self.limited.values()):
            lines.append("- Есть ограничения выборки или версии конфигурации. См. limited и config_changed.")
        lines+=["","### Свидетельства и границы выводов","",
                "В activity.json → execution лежат окна триггеров с оценкой условий. Время регистратора, допуск запуска 5 с. Временное совпадение не доказывает причинность. Отсутствие запуска требует проверки режима, вручную отключённых правил, задержек и неполных данных.",
                "В traces.runs указаны результаты HA, пути шагов и логические ответы при наличии. Время начала берётся из HA. В overview.json → error_counter_increases указаны положительные разности для совпавших групп соседних снимков. Интервал первого сравнения может начинаться до окна.",
                "В dependencies.json → topology приведены возможные циклы команд, переходы через скрипты и входы одной записи интеграции. Зависимости и конфигурация относятся к доступному снимку.",
                "В trials.cases моделируются внешнее отключение, исчезновение разрешения, потеря первого OFF и остановка сценария при перезапуске HA. Модель предполагает сохранение положения реле и отсутствие независимой блокировки. Реальное состояние оборудования неизвестно.",""]
        for obj,trial in trial_rows[:12]:
            uid=trial["entity_id"]
            if ENTITY.fullmatch(uid):
                lines.append(f"- Расчёт для `{uid}` · внешний OFF во время работы на {trial['injected_off_s']:g} с, следующая команда ON на {trial['next_on_s']:g} с от начала цикла. Проверьте отмену последующих пусков.")
        for row in stats["recurrence"]["series"][:10]:
            uid=row["example"]
            if ENTITY.fullmatch(uid):
                lines.append(f"- Повторы у `{uid}` · начал {row['starts']}, в группе {row['members']}, медиана {row['median_s']} с, MAD {row['mad_s']} с, первая запись №{row['first_seq']}.")
        for name,n in self.deltas.most_common(10):
            if re.fullmatch(r"[a-zA-Z0-9._]{1,120}",name):
                lines.append(f"- Рост счётчика `{name}` на {n}. Сверьте время ошибок с началом отказа.")
        return "\n".join(lines)
