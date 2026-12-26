"""Local-only incident cards, coverage and actionable evidence. No network or HA calls."""
from collections import Counter,defaultdict
import re
if __package__:
    from .diagnostic_metrics import settings
else:
    from diagnostic_metrics import settings

if __package__:
    from .observation import ENTITY,ieee_id,rhythm
    from .scenarios import feedback,fault_matrix,observed_chains
    from .z2m import network_ref
    from .review import event_time
else:
    from observation import ENTITY,ieee_id,rhythm
    from scenarios import feedback,fault_matrix,observed_chains
    from z2m import network_ref
    from review import event_time

BAD=(None,"unknown","unavailable")
CRITICAL=re.compile(r"насос|септик|кот[её]л|нагрев|клапан|ворот|вентиля|обогрев|pump|boiler|heater|valve|gate|вытяж|т[её]пл.{0,6}пол",re.I)
LABELS={
    "non_numeric_attribute":"Число сравнивается со списком, словарём или логическим значением. Проверьте тип атрибута",
    "check_m_vs_cm":"В описании сантиметры, датчик передаёт метры. Проверьте пересечение порога и уровень до пуска",
    "check_power_limits":"Границы мощности в описании и условиях различаются",
    "empty_actions":"Список действий пуст",
    "disabled_actions":"Все верхние действия отключены или недоступны для разбора",
    "no_trigger":"Нет включённого триггера. Возможен ручной вызов",
    "empty_range":"Нижняя граница не меньше верхней. Пересечение условий пусто",
    "opposite_states":"У одной сущности требуются разные состояния одновременно",
    "button_timestamp":"Нажатие input_button хранит время. Переход on/off не ожидается",
    "button_service":"Проверьте сервис input_button.turn_off. Кнопка не хранит состояние выключателя",
    "notify_before_off":"Ошибка уведомления до OFF может прервать последовательность",
    "outer_restart":"Внешний цикл допускает повтор серии при сохранении разрешения",
    "attribute_wake":"Триггер допускает запуск при изменении атрибутов",
    "requires_crossing":"Проверьте пересечение порога",
    "limit":"Достигнут предел проверки",
    "duplicate_choice":"Одинаковые условия choose. Поздняя ветка может быть недостижима",
    "repeat_unmodelled":"Для этого цикла нет полной модели. Проверьте остановку вручную",
    "after_delay":"Команда после паузы без новой явной проверки разрешения",
    "missing_service":"Сервис отсутствует в полученном перечне HA",
}

def title(states,k):
    name=(states.get(k,{}).get("attributes") or {}).get("friendly_name") or k
    return " ".join(str(name).split())[:110]


def peers(a,states):
    """Match fully unavailable devices with comparable controls by structural evidence."""
    index=defaultdict(list)
    by_entity={}
    for uid,r in a.registry.items():
        key=r.get("device_id")
        if isinstance(key,str):
            index[key].append((uid,r))
            by_entity[uid]=key
    together=defaultdict(set)
    for pair in str(a.options.get("colocated",""))[:4096].split(",")[:64]:
        ids=[by_entity.get(x.strip()) for x in pair.split("+")]
        if len(ids)==2 and all(ids) and ids[0]!=ids[1]:
            together[ids[0]].add(ids[1])
            together[ids[1]].add(ids[0])
    devices={}
    groups=defaultdict(list)
    for dev in a.src.get("devices",[]):
        key=dev.get("id")
        if not isinstance(key,str) or key not in index or dev.get("disabled_by"):
            continue
        members=index[key]
        active=[uid for uid,r in members if not r.get("disabled_by") and
                uid.split(".")[0] not in ("button","update","event") and
                not uid.endswith(("_last_seen","_linkquality"))]
        if not active:
            continue
        active.sort(key=lambda k:(not k.startswith(("switch.","light.","climate.","valve.")),k))
        sig=tuple(sorted((uid.partition(".")[0],str(r.get("entity_category") or ""),bool(r.get("disabled_by"))) for uid,r in members))
        group=(dev.get("via_device_id"),dev.get("area_id"),dev.get("model"),sig)
        values=[states.get(k,{}).get("state") for k in active]
        entry=dict(uid=active[0],channels=len(active),down=all(x=="unavailable" for x in values),
                   known=all(x not in BAD and not (states[k].get("attributes") or {}).get("restored") for k,x in zip(active,values)),
                   label=title(states,active[0]),model=dev.get("model_id") or dev.get("model"),members=active,
                   reported=any(a.review.reports.get(k,{}).get("count") or a.changed.get(k) for k in active),
                   group=group)
        devices[key]=entry
        if entry["known"] and all(group[:3]):
            groups[group].append(key)
    out=[]
    for key,x in devices.items():
        if not x["down"]:
            continue
        options=sorted(together[key])+groups.get(x["group"],[])[:8]
        for other in dict.fromkeys(options):
            y=devices.get(other)
            if not y or not y["known"] or other==key:
                continue
            out.append(dict(entity_id=x["uid"],peer=y["uid"],channels=x["channels"],
                         affected=x["members"][:32],peer_channels=y["channels"],models=[x["model"],y["model"]],
                         reason="owner" if other in together[key] else "area_bridge_model_channels",
                         ha_activity=bool(y["reported"]),fresh_radio_response=None))
            break
        if len(out)==150:
            break
    return out


def series(a,review):
    """Collect per-channel changes and HA report evidence separately from bridge counters."""
    patterns=[]
    by_device=defaultdict(set)
    signal_map=a.review.signals
    for uid,s in signal_map.items():
        r=rhythm(s["steps"])
        if r:
            patterns.append(dict(entity_id=uid,**r))
    known=defaultdict(set)
    for uid,row in a.registry.items():
        did=row.get("device_id")
        addr=ieee_id(row)
        if did and addr:
            for tag in ("_linkquality_","_last_seen_","_battery_","_switch_","_temperature_"):
                if row["unique_id"].startswith(addr+tag):
                    base=row["unique_id"][len(addr+tag):]
                    known[network_ref(base),addr].add(did)
        if did and not row.get("disabled_by"):
            by_device[did].add(uid)
    nodes=[]
    for key,data in a.evidence.nodes.items():
        matches=known.get(key,set())
        if len(matches)==1:
            did=next(iter(matches))
            data.update(device_id=did,channels=sorted(by_device[did])[:32])
            for uid in by_device[did]:
                if uid.endswith(("_last_seen","_linkquality")):
                    s=a.updated.get(uid,{})
                    if uid.endswith("_linkquality"):
                        val=str(s.get("state"))
                        if re.fullmatch(r"[0-9]{1,3}",val) and int(val)<=255:
                            data.update(lqi=int(val),lqi_reported=event_time(s.get("last_reported")))
                    else:
                        data["last_seen"]=event_time(s.get("state"))
        nodes.append(data)
    return patterns,nodes


def coverage(a,stats,rules):
    tr=stats["traces"]["runs"]
    windows=stats["execution"]["windows"]
    linked={r.get("launch_seq") for r in tr if r.get("steps") and r.get("launch_seq")}
    attributes=Counter()
    for w in windows:
        if w.get("status")=="context":
            tie=a.evidence.ties.get(w.get("launch_seq"))
            if tie and tie[2]:
                attributes[w["source"]]+=1
    counts=Counter()
    traces=Counter(x["source"] for x in tr if x.get("steps") and x.get("launch_seq"))
    chains=Counter()
    controls=defaultdict(list)
    for row in stats["review"]["command_evidence"]:
        if row.get("source"):
            controls[row["source"]].append(row)
            if (row.get("same_context") and row.get("launch_seq") in linked and not row.get("intervening_command")
                    and not row.get("trace_error") and row.get("trace_outcome")=="finished"):
                chains[row["source"]]+=1
    for name,obj in rules.items():
        scope=stats["execution"]["rules"].get(name,{})
        enabled=obj["source_state"]=="on"
        phase="on" if enabled else "off" if obj["source_state"]=="off" else "unavailable"
        counts[phase]+=1
        supported=scope.get("supported",0)
        unsupported=scope.get("unsupported",0)
        kind="partial" if supported and unsupported else "all" if supported else "unknown" if unsupported else "manual"
        if enabled:
            counts[kind]+=1
            counts["ran"]+=int(bool(a.launches[name]))
        obj["coverage"]=dict(phase=phase,triggers=kind,launches=a.launches[name],attributes=attributes[name],
                             linked_steps=traces[name],context_commands=chains[name],
                             commands=len(controls[name]),mode=scope.get("mode"))
    counts["linked_steps"]=len({r.get("launch_seq") for r in tr if r.get("domain")=="automation" and r.get("steps") and r.get("launch_seq")})
    counts["launches"]=sum(n for uid,n in a.launches.items() if uid.startswith("automation."))
    counts["extra_unavailable"]=sum(k.startswith("automation.") and k not in rules and v.get("state")=="unavailable"
                                     for k,v in a.updated.items())
    return counts


def build(a,stats,meta,job):
    states=a.updated
    rules={o["source"]:o for o in a.links["objects"] if "model" in o and isinstance(o["source"],str)
           and o["source"].startswith("automation.")}
    active={n for n in rules if rules[n].get("source_state")=="on"}
    counts=coverage(a,stats,rules)
    pairs=peers(a,states)
    trends,nodes=series(a,stats["review"])
    writers,edges,cycles,limited=feedback(rules,active)
    peers_by_uid={k:p for p in pairs for k in p["affected"]}
    anchors,changes=observed_chains(a.review)
    observed=[]
    for row in stats["execution"]["windows"]:
        change=changes.get(row["trigger_seq"])
        if change and row.get("status")=="context":
            seg,ctx,uid,v=change
            parent=anchors.get((seg,ctx))
            if parent and parent[0]<row["trigger_seq"]:
                observed.append(dict(sender=parent[1],receiver=row["source"],entity_id=uid,state=v,launch_seq=row.get("launch_seq")))
    issues=[]
    records=[]
    loads=[]
    related=defaultdict(set)
    critical={k.strip() for k in str(a.options.get("critical_loads",""))[:4096].split(",") if ENTITY.fullmatch(k.strip())}
    def card(level,code,uid,what,proof,next_step,keys=None):
        if len(issues)<2500:
            stable=code+"|"+uid
            issues.append(dict(priority=level,key=stable,entity_id=uid,name=title(states,uid),
                               finding=what,evidence=proof[:900],next=next_step,checks=sorted(set(keys or [code]))))
    for name,obj in rules.items():
        job.check()
        cov=obj["coverage"]
        model=obj["model"]
        flags=obj["checks"]+model["flags"]
        refs={r["entity_id"]:r["enabled_roles"] for r in obj["references"] if r["enabled_roles"]}
        bad={k:roles for k,roles in refs.items() if states.get(k,{}).get("state") in BAD}
        codes=[f["code"] for f in flags]
        record=dict(entity_id=name,name=title(states,name),**cov,checks=codes,
                    blocked=sorted(bad),dynamic=obj.get("dynamic",False))
        record["evidence_paths"]=[f.get("path") for f in obj["checks"] if f.get("path")]
        record["conclusion"]=("disabled" if cov["phase"]=="off" else "unavailable" if cov["phase"]!="on" else
                              "restart_risk" if model["simulations"] else
                              "logic" if set(codes)&{"opposite_states","empty_range","button_service","non_numeric_attribute","duplicate_choice"} else
                              "dependency" if bad or "missing_service" in codes else
                              "empty" if "empty_actions" in codes else
                              "command_evidence" if cov["context_commands"] else
                              "limited" if cov["triggers"] in ("partial","unknown") else
                              "not_observed" if not cov["launches"] else "observed")
        records.append(record)
        if name not in active:
            continue
        for uid in refs:
            related[uid].add(name)
        symptoms=[LABELS[k] for k in dict.fromkeys(codes) if k in LABELS and k not in ("requires_crossing","attribute_wake","outer_restart")]
        reasons=[k for k in codes if k not in ("requires_crossing","attribute_wake","outer_restart")]
        missing=[x["service"] for x in flags if x["code"]=="missing_service"]
        if missing:
            symptoms.append(", ".join(missing[:4]))
        compare=None
        for k,roles in list(bad.items())[:12]:
            value=states.get(k,{}).get("state") or "нет состояния"
            roles_ru="/".join({"trigger":"вход","condition":"условие","action":"действие","target":"цель"}.get(s,"ссылка") for s in roles)
            symptoms.append(f"{title(states,k)} · {roles_ru} · {value}")
            reasons.append("dependency/"+k)
            if k in peers_by_uid:
                compare=peers_by_uid[k]
        if "empty_actions" in codes:
            symptoms.append(f"Запусков {cov['launches']}, из них при изменении атрибутов по контексту {cov['attributes']}")
        if symptoms:
            head="Проверить зависимости и условия"
            advice="Сверить последовательность в трассе. Недоступность получателя уведомления не отменяет предыдущие команды."
            severity=2 if bad or set(codes)&{"opposite_states","button_service","non_numeric_attribute","missing_service","empty_range"} else 3
            if "non_numeric_attribute" in codes:
                sensors=[x.get("entity_id","")+("."+x["attribute"] if x.get("attribute") else "")
                         for x in flags if x["code"]=="non_numeric_attribute"]
                if "zone.home.persons" in sensors:
                    advice="Для подсчёта людей проверьте числовое состояние zone.home без атрибута persons."
                symptoms.append("Проверить числовой вход — "+", ".join(sensors[:4]))
                head="Нечисловое условие"+(" и недоступная зависимость" if bad else "")
                if "zone.home.persons" not in sensors:
                    advice="Проверьте тип значения, затем дождитесь нового подходящего события."
            elif "empty_actions" in codes:
                head=f"Пустое правило · запусков за период {cov['launches']}"
                advice="Проверить, нужен ли черновик. Для триггера state уточнить from или to. Частота сама по себе не доказывает петлю."
            if compare:
                peer=compare["peer"]
                symptoms.append("Сопоставимое устройство — "+title(states,peer)+
                                (" (монтаж указан владельцем)" if compare["reason"]=="owner" else " (общие область, мост, тип и каналы)")+
                                ". Свежий ответ по радио не подтверждён.")
                advice="Сравнить свежие ответы обоих узлов без переключения. "+(advice if "non_numeric_attribute" in codes else "После восстановления повторно проверить условия правила.")
            card(severity,"rule",name,head,". ".join(symptoms),advice,reasons)
        for trial in model["simulations"]:
            target=trial["target"]
            critical.add(target)
            trial["guard_tests"]=fault_matrix(trial,rules,writers[target])
            plan=trial["steps_on"]
            minutes=all(t%60==0 for t in plan)
            times=", ".join("%g"%(v/60 if minutes else v) for v in plan[:8])
            unit="мин" if minutes else "с"
            desc=f"Модель. Пуски через {times} {unit} от начала серии. Защитный OFF сам по себе не отменяет следующую команду."
            if "possible_next_s" in trial:
                when=trial["possible_next_s"]
                mark=("%g мин"%(when/60)) if when%60==0 else ("%g с"%when)
                desc+=f" При сохранении сигнала возможен новый пуск через {mark} от старта. Пауза между сериями {trial['pause_s']:g} с."
            desc+=f" Запусков самого правила за период {cov['launches']}."
            card(1,"restart/"+name,target,"Возможен повторный пуск после остановки",desc,
                 "Проверить повторное разрешение перед каждым пуском и независимую блокировку. Не испытывать отказ на оборудовании.")
    for p in pairs:
        k=p["entity_id"]
        if not any(related[x] for x in p["affected"]):
            card(2,"pair",k,"Все основные каналы недоступны",
                 "Для сравнения — "+title(states,p["peer"])+". Сохранённое значение не доказывает живую связь.",
                 "Сравнить свежесть ответов устройств и состояние моста.")
    for uid in sorted(set(writers)|critical):
        group=writers[uid]
        names=sorted(related[uid])
        guarded=[n for n,v in group if v=="turn_off"]
        flagged=uid in critical or bool(CRITICAL.search(title(states,uid)+" "+" ".join(title(states,k) for k in names[:12])))
        if not (flagged or len(group)>1):
            continue
        guards=[]
        for name in sorted(set(guarded)):
            obj=rules[name]
            ins=[r["entity_id"] for r in obj["references"] if set(r["enabled_roles"])&{"trigger","condition"}]
            guards.append(dict(source=name,inputs=ins,missing=[k for k in ins if states.get(k,{}).get("state") in BAD],
                           notice_steps=obj["model"]["notices"],ordered=obj["model"]["ordered"][:32]))
        shared=set.intersection(*(set(g["inputs"])-{uid} for g in guards)) if len(guards)>1 else set()
        loads.append(dict(entity_id=uid,critical_candidate=flagged,rules=names,commands=group,
                          stops=guards,common_inputs=sorted(shared),hardware_protection="unknown"))
        if flagged:
            faults=[]
            for g in guards:
                obj=rules[g["source"]]
                faults.extend(LABELS[f["code"]] for f in obj["checks"] if f["code"] in ("check_power_limits","check_m_vs_cm"))
                if g["missing"]:
                    faults.append("Нет показаний — "+", ".join(title(states,k) for k in g["missing"][:3]))
            if not guards:
                faults.append("Во включённых правилах не найден прямой OFF")
            elif not any(v=="turn_on" for n,v in group):
                faults.append("Прямое включение из правил не найдено. Проверьте ручное или внешнее управление")
            if shared:
                faults.append("Общие входы остановки — "+", ".join(sorted(shared)[:4]))
            if faults:
                card(1 if guards else 2,"guard",uid,"Проверить цепь остановки",". ".join(dict.fromkeys(faults)),
                     "Сверить единицы и состояние входов до запуска. Наличие аппаратной защиты неизвестно.")
    for row in stats["traces"]["runs"]:
        if row.get("step_errors") and row.get("source") in active:
            card(2,"step_error",row["source"],"Ошибка внутри шага автоматизации",
                 str(row["outcome"])+" · "+", ".join(row["step_errors"][:4])+" · №"+str(row["step_error_seq"]),
                 "Откройте трассу и проверьте шаг. Ложное условие и ошибка вычисления различаются.")
        if row.get("source") in active and (row.get("error") or row.get("outcome") in ("error","failed","failed_single","failed_max_runs")):
            card(2,"trace",row["source"],"Ошибка или отказ запуска по трассе HA",
                 str(row.get("outcome"))+" · "+str(row.get("last_step") or "нет шага"),
                 "Сверить последний шаг, режим запуска и доступность сервиса.")
    previous={}
    repeated=Counter()
    for seg,t,seq,uid,want,ctx in a.review.calls:
        prior=previous.get((seg,uid))
        if prior and 0<=t-prior[0]<=5 and prior[1]==want:
            repeated[uid]+=1
        previous[seg,uid]=(t,want)
    for uid,n in repeated.most_common(30):
        card(3,"repeat",uid,"Повтор команды в пределах 5 с",f"Повторов подряд {n}.",
             "Проверить ожидаемые повторные попытки, кнопки и контексты.")
    for group in cycles[:50]:
        name=group[0]
        card(2,"loop",name,"Возможная обратная связь по направлению команды",
             ", ".join(group[:8]),"Сверить режим, выдержки и условия. Совпадение направлений не доказывает зацикливание.")
    for seq in observed[:100]:
        if seq["sender"]==seq["receiver"]:
            card(2,"self",seq["sender"],"Своя команда связана с новым запуском",
                 f"Изменение {seq['entity_id']} и запуск №{seq['launch_seq']} связаны контекстом.",
                 "Проверить, требуется ли этот повтор и есть ли предел.")
    for s in stats["recurrence"]["series"][:40]:
        card(2,"recurrence",s["example"],"Повторяющаяся недоступность",
             f"Начал {s['starts']}, в группе {s['members']}. Медианный интервал {s['median_s']} с.",
             "Сопоставить время с журналом интеграции. Число сущностей не равно числу отказавших устройств.")
    readable={"check_humidity":"крайнее значение влажности","check_pressure":"неположительное давление",
              "clock":"отметка времени в будущем","slower_last_seen":"изменился ритм связи"}
    for s in stats["review"]["channels"]:
        if s["flags"] or s["evidence"]=="device_only":
            card(2 if s["flags"] else 3,"channel",s["entity_id"],"Сверить канал датчика",
                 f"Изменений {s['changes']}, обновлений прежнего значения на снимках {s['same_value_advances']}. "+
                 (", ".join(readable.get(k,k) for k in s["flags"]) or "Есть активность устройства без подтверждения обновления канала."),
                 "Проверить последнее сообщение именно с этим измерением. Постоянное значение допустимо.")
    for s in trends:
        if s["shift"]!="none":
            card(3,"rhythm",s["entity_id"],"Изменился ритм смены значения",
                 f"Медиана {s['median_s']} с, сглаженный интервал {s['ewma_s']} с.",
                 "Сравнить режимы работы. Между сменами значения могли поступать одинаковые отчёты.")
    for pair in stats["review"]["opposite_commands"][:40]:
        if pair["different_rules"]:
            card(2,"conflict",pair["entity_id"],"Разные правила дали противоположные команды",
                 f"События {pair['first_seq']} и {pair['second_seq']}, интервал {pair['delta_s']} с.",
                 "Сверить с ожидаемой длительностью импульса.")
    details=a.history.result(a,stats,meta,loads)
    for profile in details["profiles"]:
        for ch in profile["channels"]:
            rhythm=ch.get("rhythm",{})
            at=details.get("baseline_at")
            if (rhythm.get("overdue") and ch.get("property") in ("temperature","humidity","co2","pressure")
                    and at and 0<=meta["end"]-at<=660 and ch["status"]=="known"):
                card(3,"late_report",ch["entity_id"],"В последнем снимке HA есть задержка отчёта",
                     f"Возраст отчёта {rhythm['age_s']} с. Порог наблюдения {rhythm['limit_s']} с.",
                     "Проверить публикации канала. Неизменное значение само по себе допустимо.")
    for window in stats["execution"]["windows"]:
        if window.get("status")=="capacity_observed":
            card(3,"capacity",window["source"],"В момент триггера правило было занято",
                 f"Последнее значение current в HA — {window['running']}. Рядом нет связанного запуска.",
                 "Сверить режим, лимит очереди и время завершения предыдущих запусков. Отказ не подтверждён.")
    for result in details["feedback"]:
        if result["result"]=="opposite":
            card(1,"feedback",result["entity_id"],"Датчик показал обратный переход",
                 f"Команда №{result['command_seq']}, событие №{result['feedback_seq']} у {result['sensor']}.",
                 "Сверить полярность и задержку датчика, проверить нагрузку на месте.")
    for load in loads:
        if load["shared_devices"]:
            card(2,"common_path",load["entity_id"],"У остановок есть общая зависимость",
                 "На путях входных сигналов совпадают устройства или шлюзы в реестре HA.",
                 "Проверить независимость аварийного отключения при потере этого узла.")
    issues.sort(key=lambda row:(row["priority"],"non_numeric_attribute" not in row["checks"],row["key"]))
    unique={}
    for issue in issues:
        if issue["key"] in unique:
            current=unique[issue["key"]]
            current["occurrences"]=current.get("occurrences",1)+1
        else:
            unique[issue["key"]]=issue
    issues=list(unique.values())
    counts["impacted"]=sum(1 for k in related if related[k] and states.get(k,{}).get("state") in BAD)
    counts["any_issues"]=len(issues)
    partial=bool(details["limits"] or limited or a.evidence.limited or len(issues)>=2500 or a.links["incomplete_files"] or
                 stats["execution"]["limited"] or stats["execution"]["config_changed"] or stats["review"]["limited"]
                 or meta.get("loss") or meta.get("interruptions") or meta.get("missing_start") or meta.get("missing_end"))
    return dict(schema=1,details=details,analysis=settings(a.options),site=a.site,start=meta["start"],end=meta["end"],partial=partial,
                counts=dict(counts),cards=issues,automations=records,devices=pairs,loads=loads,changes=trends,
                z2m_nodes=nodes,edges=edges,possible_cycles=cycles,linked_commands=observed,
                additional_unavailable=sorted(k for k,v in states.items() if k.startswith("automation.") and
                                              k not in rules and v.get("state")=="unavailable"))


def introduction(report):
    c=Counter(report["counts"])
    lines=["","## С чего начать", "",
           f"Включено {c['on']}, выключено {c['off']}, отдельно недоступных сущностей правил {c['extra_unavailable']}.",
           f"Из включённых срабатывали {c['ran']}. Все включённые триггеры распознаны у {c['all']}, часть у {c['partial']}.",
           f"Со связанными шагами трасс {c['linked_steps']} из {c['launches']} запусков.",
           "Без срабатывания невозможно подтвердить результат. Проверки по YAML и модели не управляют домом.",
           "Подробности в activity.json → diagnosis, сценарии в dependencies.json → objects → model."]
    extra=report.get("details",{})
    if extra:
        starts=sum(x.get("action")=="start" for x in extra.get("automatic",[]))
        lines.append(f"Автоматических сеансов MQTT, начатых в этом окне, — {starts}. Подбор и основания в details → automatic.")
        sel=extra.get("selection")
        if sel:
            lines.append(f"Сравнения каналов · показано {sel['shown']} из {sel['eligible']}, вне выборки {sel['omitted']}. "
                         f"Охвачено устройств {sel['represented']} из {sel['devices']}. "
                         f"Без подходящего устройства {sel['without_device']}. Счётчики по узлам в details → selection.")
            if sel["source_limit_hits"]:
                lines.append("Исчерпан лимит источников. Числа отражают только учтённые каналы.")
        lines.extend([f"Паспортов Zigbee {len(extra['profiles'])}. "
                      f"Команд с назначенным датчиком обратной связи {len(extra['feedback'])}.",
                      "Для разбора отказов откройте activity.json → diagnosis → details. Отсутствие наблюдений не доказывает исправность.",
                      "Недостающие источники — "+(", ".join(extra["missing"]) or "не выявлены среди проверяемых")+"."])
    if report["partial"]:
        lines.append("Есть ограничения записи, анализа или изменения конфигурации. Проверить границы.")
    priorities=Counter(x["priority"] for x in report["cards"])
    lines.append(f"Карточки · P1 {priorities[1]}, P2 {priorities[2]}, P3 {priorities[3]}. "
                 "В этом файле до 20 приоритетных карточек. Все уровни в activity.json → diagnosis → cards.")
    visible=[x for x in report["cards"] if x["priority"]<3 or report.get("analysis",{}).get("show_observations")]
    for x in visible[:20]:
        def clean(t):
            return re.sub(r"[^\w .,/()№%–—ёЁ-]"," ",t)
        lines.extend(["",f"### {clean(x['name'])} · {clean(x['finding'])}",clean(x["entity_id"]),
                      clean(x["evidence"])+(f" · повторений {x['occurrences']}" if x.get("occurrences") else ""),clean(x["next"])])
    return "\n".join(lines)+"\n"
