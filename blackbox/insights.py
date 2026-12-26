"""Local time-aligned evidence for the audit. No device I/O."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque

if __package__:
    from .diagnostic_metrics import settings, fair_rows
else:
    from diagnostic_metrics import settings, fair_rows

if __package__:
    from .autowatch import Fleet
    from .observation import ieee_id
    from .telemetry import obj, rows, fields
    from .review import event_time
    from .z2m import network_ref
else:
    from autowatch import Fleet
    from observation import ieee_id
    from telemetry import obj, rows, fields
    from review import event_time
    from z2m import network_ref

BAD = (None, "unknown", "unavailable")
PRIMARY = ("switch.", "light.", "climate.", "valve.", "fan.")
CLUSTERS = {"temperature": 0x402, "humidity": 0x405, "pressure": 0x403,
            "co2": 0x40d, "illuminance": 0x400, "power": 0xb04}
LABELS = {"carbon_dioxide": "co2", "atmospheric_pressure": "pressure"}


def channel(uid, rec, states):
    attrs = obj(obj(states.get(uid)).get("attributes"))
    name = attrs.get("device_class") or rec.get("original_device_class") or rec.get("device_class")
    if not isinstance(name, str):
        name = next((k for k in CLUSTERS if uid.endswith("_"+k)), None)
    if uid.startswith(("switch.", "light.")):
        return "state"
    return LABELS.get(name, name)


def bridge_matches(rec, addr, network):
    """Match only known HA MQTT discovery suffixes, never an address across brokers."""
    if not network or ieee_id(rec) != addr:
        return False
    suffix = rec["unique_id"][len(addr)+1:]
    return any(suffix.startswith(prop+"_") and network_ref(suffix[len(prop)+1:]) == network
               for prop in (*CLUSTERS, "switch", "light", "state", "last_seen", "linkquality", "battery",
                           "voltage", "energy", "contact", "occupancy", "action", "current", "smoke"))


def combine(a):
    """Match by device registry. Do not equate an HA area with measured distance."""
    members, nearby, similar = defaultdict(list), defaultdict(list), defaultdict(list)
    devices = {r["id"]: r for r in a.src.get("devices", []) if isinstance(r.get("id"), str)}
    for uid, rec in a.registry.items():
        did = rec.get("device_id")
        if isinstance(did, str) and not rec.get("disabled_by") and not devices.get(did, {}).get("disabled_by"):
            members[did].append(uid)
    for pair in str(a.options.get("colocated", ""))[:4096].split(",")[:64]:
        ids = [a.registry.get(k.strip(), {}).get("device_id") for k in pair.split("+")]
        if len(ids) == 2 and ids[0] != ids[1] and all(isinstance(d, str) and d in members for d in ids):
            for x, y in (ids, ids[::-1]):
                nearby[x].append((y, "owner"))
    for did, uids in members.items():
        uids.sort(key=lambda k: (not k.startswith(PRIMARY), k))
        dev = devices.get(did, {})
        key = tuple(dev.get(k) for k in ("via_device_id", "area_id", "model"))
        if all(isinstance(k, str) and k for k in key):
            similar[key, tuple(sorted(u.partition(".")[0] for u in uids))].append(did)
    for group in similar.values():
        for did in group:
            nearby[did].extend((other, "area_bridge_model_channels") for other in group[:8] if did != other)
    return members, nearby, devices


class History:
    def __init__(self):
        self.segment = 0
        self.open = {}
        self.episodes = []
        self.latest_overflow = {}
        self.episode_counts = Counter()
        self.uncounted = 0
        self.changes = defaultdict(list)
        self.n = 0
        self.service = deque(maxlen=600)
        self.bridge = {}
        self.catalog = {}
        self.messages = deque(maxlen=3000)
        self.automatic = deque(maxlen=160)
        self.baseline = {}
        self.last = {}
        self.limits = set()
        self.start = None
        self.breaks = {}
        self.reports = defaultdict(list)
        self.count = 0

    def add(self, target, row, name):
        if len(target) >= target.maxlen:
            self.limits.add(name)
        target.append(row)

    def snapshot(self, t, src, data):
        if src == "states":
            for item in rows(data, 30000):
                uid = item.get("entity_id")
                at = event_time(item.get("last_reported"))
                if not isinstance(uid, str) or not at or item.get("state") in BAD:
                    continue
                prev = self.last.get(("at", uid))
                if prev and at > prev and at <= t+1:
                    if self.count < 60000:
                        self.reports[uid].append(at)
                        self.count += 1
                    else:
                        self.limits.add("reports")
                if len(self.last) < 40000 or prev:
                    self.last["at", uid] = at
        if src=="auto_watch" and isinstance(data,dict):
            self.baseline=data
            if data.get("limited"):
                self.limits.add("auto_watch")
        if src == "z2m_info" and isinstance(data,dict):
            if data:
                self.bridge["info"] = data
            else:
                self.bridge.pop("info",None)
        if src == "z2m_inventory" and isinstance(data, dict):
            self.catalog = dict(data)
        if src not in ("integrations", "repairs", "errors", "collection", "core"):
            return
        if src == "integrations":
            value = {x["entry_id"]: fields(x, "domain state disabled_by") for x in rows(data, 4096)
                     if isinstance(x.get("entry_id"), str)}
            old = self.last.get(src, {})
            for key, entry in value.items():
                if entry != old.get(key) and (key in old or entry.get("state") not in ("loaded", "not_loaded")):
                    self.add(self.service, dict(at=t, source=src, entry_id=key, previous=old.get(key), **entry), "server")
        else:
            if src == "repairs":
                value = list(rows(data, 512))
            elif src == "errors":
                value = dict(groups=len(data) if isinstance(data, list) else None,
                             occurrences=sum(x["count"] for x in rows(data) if type(x.get("count")) is int))
            else:
                value = fields(data, "state safe_mode version") if src == "core" else data
            if value != self.last.get(src):
                info = {"count": len(value)} if src == "repairs" else value
                self.add(self.service, dict(at=t, source=src, summary=info), "server")
        self.last[src] = value

    def begin(self, initial, start):
        self.start = start
        if start is not None:
            for uid, state in (initial or {}).items():
                if obj(state).get("state") == "unavailable":
                    self.down(uid, start, None)

    def down(self, uid, t, seq):
        if uid in self.open:
            return
        if len(self.episode_counts) >= 50000 and uid not in self.episode_counts:
            self.limits.add("episode_sources")
            self.uncounted += 1
            return
        self.episode_counts[uid] += 1
        row = dict(entity_id=uid, start=t, seq=seq, segment=self.segment, outcome="open")
        if len(self.episodes) < 10000:
            self.episodes.append(row)
        else:
            # Even after a storm of repeated transitions, keep a later rare source.
            self.limits.add("episodes")
            if uid in self.latest_overflow or len(self.latest_overflow) < 10000:
                self.latest_overflow[uid] = row
        self.open[uid] = row

    def event(self, t, kind, body, seq, broken):
        if broken:
            if len(self.breaks)<20000:
                self.breaks[self.segment] = t
            for row in self.open.values():
                row.update(end=t, outcome="gap")
            self.open.clear()
            self.segment += 1
        if kind == "state_changed":
            data = obj(body.get("data"))
            uid = data.get("entity_id")
            if not isinstance(uid, str):
                return
            val = obj(data.get("new_state")).get("state")
            if val == "unavailable":
                self.down(uid, t, seq)
            else:
                if uid in self.open:
                    self.open.pop(uid).update(end=t, end_seq=seq, outcome="unknown" if val in BAD else "recovered")
                if val not in BAD and not obj(obj(data.get("new_state")).get("attributes")).get("restored"):
                    if self.n < 80000:
                        self.changes[self.segment, uid].append((t, seq))
                        self.n += 1
                    else:
                        self.limits.add("activity")
        elif kind == "z2m_inventory" and body.get("kind") in ("groups", "devices"):
            self.catalog[body["kind"]] = body
        elif kind == "auto_watch":
            self.add(self.automatic,dict(body,at=t,seq=seq),"auto_watch")
        elif kind == "mqtt_history":
            for item in rows(body.get("items"),30):
                self.add(self.messages, dict(item, address=body.get("address"), at=t, seq=seq,
                                              segment=self.segment, history=True), "mqtt")
        elif kind == "z2m_device":
            self.add(self.messages, dict(body, at=t, seq=seq, segment=self.segment), "mqtt")
        elif kind == "z2m_bridge":
            key = body.get("kind")
            if key in ("state", "info", "health"):
                item = {k:v for k,v in body.items() if k != "nodes"}
                if t>=self.bridge.get(key,{}).get("at",0):
                    self.bridge[key] = dict(item, at=t)
                if key == "state" or obj(item.get("mqtt")).get("queued") or obj(item.get("mqtt")).get("connected") is False:
                    self.add(self.service, dict(at=t, seq=seq, source="mqtt", state=item.get("state"),
                             retained=item.get("retained"), mqtt=item.get("mqtt")), "server")
        elif kind == "collection_status":
            self.add(self.service, dict(at=t, seq=seq, source="collection", summary=body), "server")
        elif kind == "integration_status":
            self.add(self.service, dict(at=t, seq=seq, source=kind, **fields(body, "entry_id state domain disabled_by")), "server")
        elif kind in ("disconnected", "loss", "startup", "automation_reloaded", "homeassistant_started", "homeassistant_stop"):
            self.add(self.service, dict(at=t, seq=seq, source=kind), "server")

    def compare(self, a, end, members, nearby):
        out = []
        fleet = Fleet(a.registry,a.src.get("devices"),a.updated,a.src.get("zigbee"),options=a.options)
        network = obj(self.catalog.get("devices")).get("network_ref")
        live=defaultdict(list)
        for msg in self.messages:
            if (not msg.get("history") and msg.get("retained") is False and msg.get("kind")=="reading"
                    and msg.get("network_ref")==network):
                live[msg.get("segment"),msg.get("address")].append((msg["at"],msg["seq"]))
        def sample(did,episode,end):
            if did not in fleet.addresses or network_ref(fleet.bases[did])!=network:
                return None
            events=live.get((episode["segment"],fleet.addresses[did]),[])
            pos=bisect_left(events,(episode["start"],episode["seq"] or 0))
            if pos<len(events) and events[pos]<(end,episode.get("end_seq",2**63)):
                return events[pos][1]
        # Select before expensive peer comparisons. Prefer unresolved, new and
        # recent observations, then rotate between devices, not just entities.
        ranked={}
        limit=settings(a.options)["comparison_limit"]
        by_device=Counter()
        for uid,n in self.episode_counts.items():
            did=a.recurrence.devices.get(uid)
            if did in members and uid in members[did]:
                by_device[did]+=n
        pool=[]
        for episode in [*self.episodes, *self.latest_overflow.values()]:
            uid=episode["entity_id"]
            did=a.recurrence.devices.get(uid)
            if did in by_device and uid in members[did]:
                pool.append(dict(episode,device_id=did))
        pool.sort(key=lambda e:(e["outcome"]!="open", e["seq"] is None,
                                -e["start"], not e["entity_id"].startswith(PRIMARY), e["entity_id"]))
        sample_rows=fair_rows(pool,limit)
        shown=Counter(e["device_id"] for e in sample_rows)
        total=sum(by_device.values())
        self.selection=dict(eligible=total, shown=len(sample_rows), omitted=total-len(sample_rows),
                            devices=len(by_device), represented=len(shown), limit=limit,
                            without_device=sum(self.episode_counts.values())-total,
                            source_limit_hits=self.uncounted,
                            by_device=[dict(device_id=d,total=n,shown=shown[d]) for d,n in by_device.items()])
        if total>len(sample_rows):
            self.limits.add("comparisons")
        for row in sample_rows:
            episode=row
            uid=row["entity_id"]
            did=row["device_id"]
            start, stop = episode["start"], episode.get("end", end)
            row["duration_s"]=round(max(0, stop-start), 2)
            candidates = []
            if uid not in ranked:
                ranked[uid]=fleet.candidates(uid,a.updated,end,include_down=True)
            pairs={d:(k,"owner" if "owner" in f else "automatic",f) for _,k,d,f in ranked[uid] if d in members}
            for other, reason in nearby.get(did, [])[:8]:
                peers=members[other]
                peer=next((k for k in peers if k.partition(".")[0]==uid.partition(".")[0]),peers[0])
                pairs.setdefault(other,(peer,reason,[reason]))
            row["mqtt_seq"]=sample(did,episode,stop)
            for other,(peer,reason,basis) in pairs.items():
                events = self.changes.get((row["segment"], peer), [])
                pos = bisect_left(events, (start, episode["seq"] or 0))
                change = events[pos] if pos < len(events) and events[pos] < (stop, episode.get("end_seq", 2**63)) else None
                reports = self.reports.get(peer, [])
                i = bisect_right(reports, start)
                update = reports[i] if i < len(reports) and reports[i] < stop else None
                mqtt=sample(other,episode,stop)
                candidates.append(dict(peer=peer, reason=reason, basis=basis, peer_mqtt_seq=mqtt,
                                       change_seq=change[1] if change else None,
                                       report_at=update, activity=bool(change or update)))
            if candidates:
                candidates.sort(key=lambda c:(c["reason"] != "owner", not bool(c["peer_mqtt_seq"]),not c["activity"]))
                row.update(candidates[0])
            out.append(row)
        return out

    def clusters(self, a, devices):
        result = []
        for width in (1, 10, 60):
            batch = {}
            anchor = None
            for seg, uid, seq, at in [*a.recurrence.starts, (-1, None, None, 0)]:
                did = a.recurrence.devices.get(uid)
                if uid and not did:
                    continue
                if anchor and (seg != anchor[0] or at-anchor[1] > width):
                    if len(batch) >= 2:
                        entries = {a.registry[k].get("config_entry_id") for k in batch.values() if k in a.registry}
                        platforms = {a.registry[k].get("platform") for k in batch.values() if k in a.registry}
                        via = {devices.get(d, {}).get("via_device_id") for d in batch}
                        path = "multiple_platforms" if len(platforms-{None}) > 1 else (
                            "shared_gateway" if None not in via and len(via)==1 else
                            "shared_integration" if None not in entries and len(entries)==1 else "undetermined")
                        result.append(dict(window_s=width, at=anchor[1], seq=anchor[2], devices=len(batch),
                                      examples=list(batch.values())[:12], platforms=sorted(platforms-{None}), hypothesis=path))
                    batch = {}
                    anchor = None
                if did:
                    anchor = anchor or (seg, at, seq)
                    batch.setdefault(did, uid)
        if len(result) > 150:
            self.limits.add("clusters")
        return sorted(result, key=lambda x:(-x["devices"], x["window_s"]))[:150]


    def feedback(self, a, end, commands):
        mapping = {}
        for pair in str(a.options.get("feedback", ""))[:4096].split(","):
            key, _, sensor = pair.partition("=")
            if sensor.startswith("binary_sensor."):
                mapping[key] = sensor
        calls = list(a.review.calls)
        indexed = {(s,k):(i,seg,t) for i,(seg,t,s,k,_,_) in enumerate(calls)}
        by_sensor = defaultdict(list)
        for seg,t,s,uid,old,new,_ in a.review.transitions:
            by_sensor[seg,uid].append((s,t,old,new))
        out = []
        for command in commands:
            uid, seq = command["entity_id"], command["command_seq"]
            sensor = mapping.get(uid)
            if not sensor or (seq,uid) not in indexed:
                continue
            i,seg,t = indexed[seq,uid]
            row = dict(command, sensor=sensor, result="no_transition")
            if end < t+120 or self.breaks.get(seg, float("inf")) <= t+120 or a.review.limited.intersection({"transitions","calls"}):
                row["result"] = "incomplete"
            subsequent = next((s for g,at,s,k,_,_ in calls[i+1:] if g==seg and k==uid and at <= t+120), None)
            if subsequent:
                row["result"] = "intervening_command"
            for s,at,old,new in by_sensor[seg,sensor]:
                if s<=seq or at<t:
                    continue
                if at-t>120 or (subsequent and subsequent<=s):
                    break
                result = "unknown" if not old or not new else "matched" if new==command["requested"] else "opposite"
                row.update(result=result, feedback_seq=s, delay_s=round(at-t,3))
                break
            first, second = [a.registry.get(k,{}).get("device_id") for k in (uid,sensor)]
            row["distinct_registry_devices"] = bool(first and second and first!=second)
            out.append(row)
        return out

    def profiles(self, a, members, devices, stats):
        inventory = obj(self.catalog.get("devices"))
        network = inventory.get("network_ref")
        inventory_ids = {d.get("address"): d for d in rows(inventory.get("items"))}
        zha = {d.get("device_reg_id"):d for d in rows(a.src.get("zigbee"), 2048) if d.get("device_reg_id")}
        indexed = defaultdict(list)
        owners = defaultdict(set)
        for uid, rec in a.registry.items():
            did = rec.get("device_id")
            if isinstance(did, str):
                indexed[did].append(uid)
                addr = ieee_id(rec)
                if addr:
                    owners[addr].add(did)
        profiles = []
        signals = {x["entity_id"]:x for x in stats["review"]["channels"]}
        fresh, cached, advertised = Counter(), Counter(), defaultdict(set)
        variations = defaultdict(set)
        for item in self.messages:
            if item.get("kind") != "reading" or item.get("history"):
                continue
            key = item.get("network_ref"), item.get("address")
            for prop in obj(item.get("values")):
                (fresh if item.get("retained") is False else cached)[key,prop] += 1
                if item.get("retained") is False and len(variations[key,prop])<2:
                    variations[key,prop].add(str(item["values"][prop]))
        for key in a.evidence.nodes:
            advertised[key[1]].add(key[0])
        for did in dict.fromkeys([*zha, *indexed]):
            uids = indexed[did]
            addrs = {addr for uid in uids if (addr:=ieee_id(a.registry[uid]))}
            is_zha = did in zha or any(a.registry[k].get("platform")=="zha" for k in uids)
            if not is_zha and not addrs:
                continue
            if len(profiles)>=1024:
                self.limits.add("profiles")
                break
            addr = next(iter(addrs)) if len(addrs)==1 else None
            linked = (addr and network and not is_zha and len(owners[addr])==1 and
                      any(bridge_matches(a.registry[uid],addr,network) for uid in uids))
            radio = zha.get(did,{}) if is_zha else inventory_ids.get(addr,{}) if linked else {}
            dev = devices.get(did,{})
            profile = dict(device_id=did, source="zha" if is_zha else "mqtt",
                           name=dev.get("name_by_user") or dev.get("name") or did,
                           model=radio.get("model_id") or radio.get("model") or dev.get("model"),
                           manufacturer=radio.get("manufacturer") or dev.get("manufacturer"),
                           address=addr or radio.get("ieee"), area=dev.get("area_id"),
                           via=dev.get("via_device_id"), in_inventory=bool(radio),
                           in_health=bool(addr and advertised.get(addr)), channels=[], checks=[])
            profile.update(fields(radio, "power_source software_build_id sw_version manufacturer_code quirk_class quirk_applied supported interview_state"))
            eps = obj(obj(radio.get("signature")).get("endpoints") if is_zha else radio.get("endpoints"))
            profile["endpoints"] = sorted(eps)
            expected = set()
            if is_zha:
                for ep in eps.values():
                    for cluster in obj(ep).get("input", []):
                        for prop, n in CLUSTERS.items():
                            if str(cluster).lower() in (str(n), hex(n), f"0x{n:04x}"):
                                expected.add(prop)
            else:
                profile["converter"] = obj(radio.get("definition")).get("model")
                for cap in rows(radio.get("exposes")):
                    access = cap.get("access")
                    if type(access) is int and access & 1 and cap.get("property") in CLUSTERS:
                        expected.add(cap["property"])
                if radio.get("supported") is False:
                    profile["checks"].append("unsupported")
                if radio.get("interview_state") in ("FAILED", "PENDING", "IN_PROGRESS"):
                    profile["checks"].append("interview")
            if len(addrs)>1 or (addr and network and not linked):
                profile["checks"].append("ambiguous_address")
            seen = set()
            for uid in uids[:128]:
                rec = a.registry[uid]
                prop = channel(uid, rec, a.updated)
                if prop:
                    seen.add(prop)
                state = obj(a.updated.get(uid))
                status = ("disabled" if rec.get("disabled_by") else "missing" if not state else
                          "restored" if obj(state.get("attributes")).get("restored") else
                          state.get("state") if state.get("state") in ("unavailable","unknown") else "known")
                ch = dict(entity_id=uid, property=prop, status=status)
                baseline=obj(self.baseline.get("baseline")).get(uid)
                if isinstance(baseline,dict):
                    ch["rhythm"]=baseline
                if uid in signals:
                    info = signals[uid]
                    ch.update(evidence=info["evidence"], flags=list(info["flags"]), changes=info["changes"],
                              same_value_advances=info["same_value_advances"])
                    if linked and network:
                        key = ((network,addr),prop)
                        ch.update(mqtt_live=fresh[key], mqtt_cached=cached[key], mqtt_varied=len(variations[key])>1)
                        if not info["changes"] and len(variations[key])>1 and status=="known":
                            ch["flags"].append("mqtt_varied_ha_constant")
                if prop in expected and status in ("disabled","missing"):
                    profile["checks"].append(prop+"_"+status)
                profile["channels"].append(ch)
            if len(uids)>128:
                self.limits.add("profile_channels")
            else:
                profile["checks"].extend(prop+"_no_registry_match" for prop in sorted(expected-seen))
            active_props = [c["property"] for c in profile["channels"] if c.get("changes") and c.get("property") in CLUSTERS]
            for ch in profile["channels"]:
                if (active_props and ch["property"] in CLUSTERS and ch.get("changes")==0
                        and ch["status"]=="known" and ch["property"] not in active_props):
                    ch["flags"].append("other_channel_active")
            profile["expected"] = sorted(expected)
            profiles.append(profile)
        for addr, radio in inventory_ids.items():
            if addr not in owners:
                profiles.append(dict(source="mqtt",address=addr, name=radio.get("model_id") or addr,
                            manufacturer=radio.get("manufacturer"), model=radio.get("model_id"),
                            converter=obj(radio.get("definition")).get("model"),
                            endpoints=sorted(obj(radio.get("endpoints"))),expected=[],in_inventory=True,
                            in_health=bool(advertised.get(addr)),channels=[],checks=["no_ha_address_match"]))
        # Compare peers using the same manufacturer/model, not a model name alone.
        handlers = defaultdict(set)
        for p in profiles:
            handler = p.get("quirk_class") or p.get("converter")
            if handler and p["manufacturer"] and p["model"]:
                handlers[p["source"],p["manufacturer"],p["model"]].add(handler)
        for p in profiles:
            if len(handlers[p["source"],p["manufacturer"],p["model"]])>1:
                p["checks"].append("different_handlers")
        reconciliation = [dict(address=k, bridge=k in inventory_ids, ha=len(owners.get(k,())),
                               health_networks=sorted(advertised.get(k,())))
                          for k in sorted((set(inventory_ids)|set(owners)|set(advertised))-{None})[:2048]]
        return profiles, reconciliation

    def result(self, a, stats, meta, loads):
        members, nearby, devices = combine(a)
        end = meta["end"]
        profiles, roster = self.profiles(a, members, devices, stats)
        episodes = self.compare(a, end, members, nearby)
        groups = self.clusters(a, devices)
        commands = self.feedback(a, end, stats["review"]["command_evidence"])
        for load in loads:
            paths = []
            for stop in load["stops"]:
                keys = [k for k in stop["inputs"] if k!=load["entity_id"]]
                ids = {a.registry.get(k,{}).get("device_id") for k in keys}
                ids.discard(None)
                via = {devices.get(d,{}).get("via_device_id") for d in ids}
                paths.append({*ids, *(via-{None})})
            load["shared_devices"] = sorted(set.intersection(*paths)) if len(paths)>1 else []
            load["feedback_checks"] = dict(Counter(r["result"] for r in commands if r["entity_id"]==load["entity_id"]))
        source_keys = ("states","entities","devices","integrations","repairs","collection","floors","labels")
        scope = {k:dict(last_version=a.times.get(k), unavailable=a.missing.get(k)) for k in source_keys}
        missing = [k for k,x in scope.items() if x["last_version"] is None or x["unavailable"]]
        if any(p["source"]=="zha" for p in profiles) and not any(p["endpoints"] for p in profiles if p["source"]=="zha"):
            missing.append("zha_structure")
        if any(p["source"]=="mqtt" for p in profiles):
            if "devices" not in self.catalog:
                missing.append("z2m_inventory")
            if not any(n.get("reports") for n in a.evidence.nodes.values()):
                missing.append("z2m_health_live")
            if not any(item.get("kind")=="reading" and not item.get("history") and item.get("retained") is False for item in self.messages):
                missing.append("mqtt_readings")
        limited = self.limits | set(a.review.limited)
        if a.recurrence.dropped or a.recurrence.limited_registry:
            limited.add("recurrence")
        if any(obj(v).get("partial") for v in self.catalog.values()):
            limited.add("inventory")
        return dict(profiles=profiles, roster=roster, episodes=episodes, selection=self.selection, clusters=groups,
                    automatic=list(self.automatic),baseline_at=self.baseline.get("at"),
                    selected=self.baseline.get("active",[]),suspects=self.baseline.get("issues",[]),
                    feedback=commands, bridge=self.bridge, messages=list(self.messages),
                    server=sorted(self.service,key=lambda r:r["at"]), repairs=self.last.get("repairs",[]),
                    sources=scope, missing=missing, limits=sorted(limited),
                    cancelled_holds=stats["execution"].get("cancelled_holds",{}))
