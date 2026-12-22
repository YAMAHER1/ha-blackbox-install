"""Opt-in Zigbee2MQTT telemetry. Active map requests require per-request consent."""
import asyncio
import hashlib
if __package__:
    from .observation import GESTURE,button_topics,node_rows
else:
    from observation import GESTURE,button_topics,node_rows
import json
import re
import secrets
import time
from collections import deque
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout

if __package__:
    from . import telemetry, autowatch
    from .radio import integer, channel_overlap, WIDTHS
    from .vault import atomic
else:
    import telemetry, autowatch
    from radio import integer, channel_overlap, WIDTHS
    from vault import atomic


TOPICS = ("state", "info", "health", "response/networkmap")
LIMIT = 1024 * 1024
FIELDS = ("devices", "messages", "leave_count", "network_address_changes", "uptime_sec",
          "enabled", "disabled", "available", "minimum", "maximum",
          "response_time", "channel", "wifi_channel")


def validate(base):
    if (not isinstance(base, str) or len(base) > 128 or
            not re.fullmatch(r"[\w.-]+(?:/[\w.-]+)*", base) or base.endswith("/bridge")
            or any(part in (".","..") for part in base.split("/"))):
        raise ValueError()
    return base


def clean(raw):
    """Second allowlist at the export boundary. No topic, IDs, logs or config."""
    if not isinstance(raw, dict) or raw.get("kind") not in ("state","info","health","lqi"):
        return {}
    out = {"kind": raw["kind"], "retained": raw.get("retained") is True}
    if raw.get("state") in ("online", "offline"):
        out["state"] = raw["state"]
    for k in FIELDS:
        lo, hi = {"channel": (11, 26), "wifi_channel": (1, 13)}.get(k, (0, 2**53-1))
        v = integer(raw.get(k), lo, hi)
        if v is not None:
            out[k] = v
    if "wifi_channel" in out and "channel" in out:
        width = raw.get("wifi_width")
        out["wifi_width"] = width if width in WIDTHS else "unknown"
        out["overlap"] = channel_overlap(out["channel"], out["wifi_channel"], out["wifi_width"])
    return out


def network_ref(base):
    return hashlib.sha256(base.encode()).hexdigest()[:16]


def gesture(payload,retained,address,base):
    if retained is not False or not isinstance(payload,str) or len(payload)>16384:
        return
    try:
        row=json.loads(payload)
    except (ValueError,RecursionError):
        return
    action=row.get("action") if isinstance(row,dict) else None
    if isinstance(action,str) and GESTURE.fullmatch(action):
        return dict(address=address,network_ref=network_ref(base),action=action)


def parse(kind, payload, retained, wifi, local_base=None):
    if not isinstance(payload, str) or len(payload) > LIMIT:
        return None
    data = {"state":payload} if kind=="state" and payload in ("online","offline") else json.loads(payload)
    if not isinstance(data, dict):
        return None
    out = dict(kind=kind, retained=retained)
    if kind == "state" and data.get("state") in ("online","offline"):
        out["state"] = data["state"]
    elif kind == "info" and isinstance(data.get("network"),dict):
        out["channel"] = integer(data["network"].get("channel"),11,26)
        if out["channel"] is None:
            return None
        out.update(wifi_channel=wifi.get("wifi_channel"),wifi_width=wifi.get("wifi_width"))
    elif kind == "health":
        devices = data.get("devices")
        if not isinstance(devices,dict) or len(devices)>4096 or not all(isinstance(d,dict) for d in devices.values()):
            return None
        out["devices"] = len(devices)
        out["response_time"] = integer(data.get("response_time"), 10**12, 10**14)
        if isinstance(data.get("process"),dict):
            out["uptime_sec"] = data["process"].get("uptime_sec")
        for field in ("messages","leave_count","network_address_changes"):
            values = [integer(d.get(field),0,2**48) for d in devices.values()]
            if values and None not in values:
                out[field] = sum(values)
    else:
        return None
    result=clean(out)
    if kind in ("info","health"):
        result.update(telemetry.bridge_details(kind,data))
    if kind=="health" and local_base and type(retained) is bool:
        nodes=node_rows(devices)
        result.update(nodes=nodes,network_ref=network_ref(local_base),nodes_partial=len(nodes)!=len(devices))
    return result


def link_quality(base, entities, states):
    """Match HA MQTT discovery IDs for this base only. No raw device topics."""
    enabled, disabled = set(), 0
    for row in entities:
        if (row.get("platform")!="mqtt" or not str(row.get("unique_id","")).endswith("_linkquality_"+base)
                or not str(row.get("entity_id","")).startswith("sensor.")):
            continue
        if row.get("disabled_by"):
            disabled += 1
        else:
            enabled.add(row["entity_id"])
    values = []
    for row in states:
        if row.get("entity_id") in enabled:
            v = integer(row.get("state"),0,255)
            if v is not None:
                values.append(v)
    sample = dict(kind="lqi",enabled=len(enabled),disabled=disabled,available=len(values))
    if values:
        sample.update(minimum=min(values),maximum=max(values))
    return clean(sample)


class Bridge:
    def __init__(self, rec):
        self.rec = rec
        self.auto = autowatch.AutoWatch(self)
        self.path = Path(rec.store.path).with_name("z2m.json")
        self.base = ""
        self.changed = asyncio.Event()
        self.rate = self.path.with_name("map-request.json")
        self.next_request = 0
        self.request_id = 100
        self.map_deadline = 0
        self.transaction = None
        self.outcome = ""
        try:
            elapsed = time.time()-float(json.loads(self.rate.read_bytes())["at"])
            self.next_request = time.monotonic()+max(0,300-max(0,elapsed))
        except (OSError,ValueError,TypeError,KeyError,OverflowError):
            pass
        try:
            self.base = validate(json.loads(self.path.read_bytes())["base"])
        except (OSError, ValueError, TypeError, KeyError):
            pass
        self.reset()

    def reset(self):
        self.state = "connecting" if self.base else "disabled"
        self.transaction = None
        self.outcome = ""
        self.socket = None
        self.challenge = None
        self.latest = {}
        self.invalid = set()
        self.limited = False
        self.lqi = None
        self.maps = deque(maxlen=12)
        self.map_error = False
        self.clear_nodes()
        self.clear_catalog()

    def clear_catalog(self):
        self.auto.reset()
        self.catalog={}
        self.info_snapshot={}
        self.aliases={}
        self.track={}
        self.track_until=0
        self.mode=None
        if getattr(self,"timer",None):
            self.timer.cancel()
        self.timer=None

    async def recent(self,address,token,url,automatic=False):
        if __package__:
            from .preferences import mqtt_device
        else:
            from preferences import mqtt_device
        base=self.base
        name=self.aliases.get(address)
        if not name or not token or not self.rec.store.options.get("z2m_inventory"):
            raise ValueError()
        if time.monotonic()<getattr(self,"next_recent",0):
            raise RuntimeError()
        self.next_recent=time.monotonic()+10
        did=await asyncio.to_thread(mqtt_device,self.rec.store,base,address)
        async with asyncio.timeout(12), ClientSession() as session:
            async with session.ws_connect(url,max_msg_size=4*LIMIT) as ws:
                if (await ws.receive_json()).get("type")!="auth_required":
                    raise ValueError()
                await ws.send_json(dict(type="auth",access_token=token))
                if (await ws.receive_json()).get("type")!="auth_ok":
                    raise ValueError()
                await ws.send_json(dict(id=1,type="mqtt/device/debug_info",device_id=did))
                reply=await ws.receive_json()
                if not reply.get("success") or reply.get("id")!=1:
                    raise ValueError()
                items=await asyncio.to_thread(telemetry.recent_messages,reply.get("result"),base+"/"+name)
        if not self.rec.store.options.get("z2m_inventory") or self.base!=base or self.aliases.get(address)!=name:
            raise ValueError()
        if automatic and (address not in self.auto.selected or not self.auto.enabled or
                          time.monotonic()>=self.auto.until):
            raise ValueError()
        if not self.rec.emit("mqtt_history",dict(address=address,network_ref=network_ref(base),items=items,automatic=automatic)):
            raise ValueError()
        return items

    def monitor_device(self,address,minutes):
        if self.scanning():
            raise RuntimeError()
        if minutes:
            if (not self.base or not self.rec.store.options.get("z2m_inventory") or
                    minutes not in (10,30,60) or address not in self.aliases or
                    (address not in self.track and len(self.track)>=3)):
                raise ValueError()
            self.auto.cancel("manual")
            self.track[address]=self.aliases[address]
            self.track_until=time.monotonic()+minutes*60
        else:
            self.track.clear()
            self.track_until=0
        if self.timer:
            self.timer.cancel()
        self.timer=asyncio.get_running_loop().call_later(minutes*60,self.expire) if minutes else None
        self.reload_buttons()

    def expire(self):
        self.track.clear()
        self.track_until=0
        self.timer=None
        self.auto.dirty.set()
        self.reload_buttons()

    def extra(self,kind,payload,retained,base,addr):
        if not isinstance(payload,str) or len(payload)>LIMIT or type(retained) is not bool:
            raise ValueError()
        data=payload if kind=="availability" and payload in ("online","offline") else json.loads(payload)
        common=dict(network_ref=network_ref(base),retained=retained)
        if kind in ("devices","groups"):
            projected,names=telemetry.inventory(kind,data)
            if kind=="devices":
                self.aliases=names
                if any(names.get(a)!=n for a,n in self.auto.selected.items()):
                    self.auto.cancel("renamed")
                self.auto.dirty.set()
                if any(names.get(a)!=n for a,n in self.track.items()):
                    self.expire()
            record=dict(kind=kind,**common,**projected)
            if self.catalog.get(kind)==record:
                return
            self.catalog[kind]=record
            event="z2m_inventory"
        elif kind=="event":
            result=telemetry.bridge_event(data)
            if not result:
                return
            record=dict(**common,**result)
            event="z2m_device"
        else:
            automatic=(addr in self.auto.selected and self.auto.enabled and time.monotonic()<self.auto.until)
            if not automatic and (time.monotonic()>=self.track_until or addr not in self.track):
                return
            result=telemetry.sample(kind,data)
            if not result:
                return
            record=dict(kind=kind,address=addr,values=result,automatic=automatic,**common)
            event="z2m_device"
        if (self.rec.failed or self.rec.q.qsize()>=self.rec.q.maxsize//10 or not self.rec.emit(event,record)):
            self.limited=True

    def clear_nodes(self):
        self.nodes_since=time.time()
        self.node_report=None
        self.node_cached=False
        self.node_reports=0
        self.stamps=deque(maxlen=32)

    def committed(self,at,row):
        """Report only committed counters, never carry across an opt-out or base change."""
        if (at<self.nodes_since or not self.base or not isinstance(row,dict)
                or row.get("kind")!="health" or not self.rec.store.options.get("z2m_nodes")
                or row.get("network_ref")!=network_ref(self.base) or not isinstance(row.get("nodes"),list)):
            return
        if row.get("retained") is not False:
            self.node_cached=True
            return
        if row.get("response_time"):
            if row["response_time"] in self.stamps:
                return
            self.stamps.append(row["response_time"])
        self.node_reports+=1
        self.node_report=dict(at=at,count=len(row["nodes"]),total=row.get("devices"),
                              partial=bool(row.get("nodes_partial")),reports=self.node_reports)

    def reload_buttons(self):
        if self.base:
            # Refresh only the read-only MQTT connection. Leave saved maps intact.
            self.state="connecting"
            self.socket=None
            self.challenge=None
            self.invalid.discard("button")
            self.changed.set()

    def maps_since(self, cutoff):
        return [(ts,rows) for ts,rows in self.maps if ts>=cutoff]

    def report_links(self, base, sample, at):
        if base!=self.base or not base:
            return
        self.lqi = dict(sample,received=at) if sample else None
        if sample and (sample["enabled"] or sample["disabled"]):
            self.record(sample)

    def record(self, row):
        if (self.rec.failed or self.rec.q.qsize()>=self.rec.q.maxsize//10 or
                not self.rec.emit("z2m_bridge", row)):
            self.limited = True

    def configure(self, base):
        if self.scanning() and base:
            raise RuntimeError()
        if base != "":
            base = validate(base)
        atomic(self.path, json.dumps({"base":base}).encode())
        self.base = base
        self.reset()
        self.changed.set()

    def scanning(self):
        return time.monotonic()<self.map_deadline

    def can_request(self):
        return bool(self.base and self.state=="listening" and self.socket and not self.socket.closed
                    and self.latest.get("state",{}).get("state")=="online"
                    and time.monotonic()>=self.next_request and self.rec.online
                    and not self.rec.failed and not self.rec.radio.paused()
                    and not self.rec.radio.pending and not self.rec.radio.busy
                    and self.rec.q.qsize()<self.rec.q.maxsize//10)

    def prepare(self):
        if not self.can_request():
            raise RuntimeError()
        nonce=secrets.token_urlsafe(24)
        self.challenge=(nonce,time.monotonic()+90,self.base)
        return dict(nonce=nonce,base=self.base)

    async def request_map(self, nonce):
        challenge,self.challenge=self.challenge,None
        if (not challenge or nonce!=challenge[0] or time.monotonic()>challenge[1] or
                challenge[2]!=self.base or not self.can_request()):
            raise RuntimeError()
        # Reserve the cooldown before any network I/O. Never retry a send,
        # including after a timeout, connection loss or add-on restart.
        atomic(self.rate,json.dumps(dict(at=time.time())).encode())
        self.next_request=time.monotonic()+300
        self.map_deadline=time.monotonic()+135
        self.request_id+=1
        self.transaction=secrets.token_hex(12)
        self.outcome="waiting"
        payload=json.dumps(dict(type="raw",routes=True,transaction=self.transaction))
        try:
            await asyncio.wait_for(self.socket.send_json(dict(id=self.request_id,type="call_service",
                domain="mqtt",service="publish",service_data=dict(topic=self.base+"/bridge/request/networkmap",
                payload=payload,qos=0,retain=False))),5)
        except Exception:
            self.outcome="uncertain"
            raise RuntimeError() from None

    def status(self):
        channel = self.latest.get("info",{}).get("channel")
        wifi = self.rec.radio.context()
        return dict(base=self.base, state=self.state, latest=self.latest,
                    automatic=self.auto.status(),targets=sorted(self.aliases.items()),tracking=list(self.track),
                    track_s=max(0,int(self.track_until-time.monotonic())),reset_on_check=self.mode,
                    node_report=self.node_report,node_cached=self.node_cached, lqi=self.lqi, invalid=sorted(self.invalid),
                    can_request=self.can_request(), wait=max(0,int(self.next_request-time.monotonic()+.999)),
                    outcome="timeout" if self.outcome=="waiting" and not self.scanning() else self.outcome,
                    map_error=self.map_error, map_at=self.maps[0][0] if self.maps else None,
                    overlap=channel_overlap(channel,wifi.get("wifi_channel"),wifi.get("wifi_width","unknown")),
                    limited=self.limited)

    async def listen(self, session, token, url):
        self.state = "connecting"
        base = self.base
        topics = {i:f"{base}/bridge/{k}" for i,k in enumerate(TOPICS,1)}
        opts=getattr(self.rec.store,"options",{})
        buttons=button_topics(opts.get("z2m_buttons"),base)
        extra={}
        self.mode=None
        if opts.get("z2m_inventory"):
            for name in ("devices","groups","event"):
                extra[base+"/bridge/"+name]=(name,None)
            tracking=self.track or (self.auto.selected if self.auto.enabled and time.monotonic()<self.auto.until else {})
            for addr,name in tracking.items():
                for suffix,kind in (("","reading"),("/availability","availability"),("/set","set")):
                    extra[base+"/"+name+suffix]=(kind,addr)
        for topic in dict.fromkeys([*buttons,*extra]):
            topics[len(topics)+1]=topic
        self.invalid.discard("inventory")
        pending = set(topics)
        async with session.ws_connect(url,heartbeat=25,max_msg_size=2*LIMIT) as ws:
            if (await ws.receive_json(timeout=15)).get("type")!="auth_required":
                raise ValueError()
            await ws.send_json(dict(type="auth",access_token=token))
            if (await ws.receive_json(timeout=15)).get("type")!="auth_ok":
                return "denied"
            for i,topic in topics.items():
                await ws.send_json(dict(id=i,type="mqtt/subscribe",topic=topic))
            deadline = time.monotonic()+20
            bursts = {}
            while not self.changed.is_set() and not self.rec.stop:
                timeout = max(.01,deadline-time.monotonic()) if pending else None
                if pending and time.monotonic() >= deadline:
                    return "reconnecting"
                msg = await ws.receive_json(timeout=timeout)
                if self.changed.is_set() or self.base!=base:
                    return "connecting"
                i = msg.get("id")
                if (i==self.request_id and msg.get("type")=="result" and
                        self.outcome=="waiting" and not msg.get("success")):
                    self.outcome="rejected"
                    self.map_deadline=0
                    continue
                if i not in topics:
                    continue
                if msg.get("type")=="result" and i in pending:
                    if not msg.get("success"):
                        if i>len(TOPICS):
                            self.invalid.add("inventory" if topics[i] in extra else "button")
                            pending.remove(i)
                            if not pending:
                                self.state="listening"
                                self.socket=ws
                            continue
                        code = (msg.get("error") or {}).get("code")
                        if code=="unknown_command":
                            return "no_mqtt"
                        if code in ("unauthorized", "forbidden"):
                            return "denied"
                        return "reconnecting"
                    pending.remove(i)
                    if not pending:
                        self.state = "listening"
                        self.socket = ws
                        self.auto.dirty.set()
                    continue
                if msg.get("type")!="event":
                    continue
                evt = msg.get("event") or {}
                if evt.get("topic") != topics[i]:
                    continue
                kind = TOPICS[i-1] if i<=len(TOPICS) else "gesture"
                # Bound workload even if a broker is flooding an exact topic.
                now = time.monotonic()
                start,count = bursts.get(i,(now,0))
                if now-start >= 1:
                    start,count = now,0
                if count >= (12 if kind=="state" else 4):
                    self.limited = True
                    continue
                bursts[i] = start,count+1
                if topics[i] in extra and self.rec.store.options.get("z2m_inventory"):
                    category,addr=extra[topics[i]]
                    try:
                        self.extra(category,evt.get("payload"),evt.get("retain"),base,addr)
                    except (ValueError,TypeError,RecursionError,OverflowError):
                        self.invalid.add("inventory")
                    if topics[i] not in buttons:
                        continue
                if kind=="gesture":
                    action=gesture(evt.get("payload"),evt.get("retain"),buttons[topics[i]],base)
                    if action:
                        if self.rec.failed or self.rec.q.qsize()>=self.rec.q.maxsize//10 or not self.rec.emit("z2m_gesture",action):
                            self.limited=True
                    continue
                if kind=="response/networkmap":
                    if evt.get("retain"):
                        continue
                    if __package__:
                        from .mesh import networkmap
                    else:
                        from mesh import networkmap
                    owned=False
                    try:
                        payload=evt.get("payload")
                        if not isinstance(payload,str) or len(payload)>LIMIT:
                            raise ValueError()
                        envelope=await asyncio.to_thread(json.loads,payload)
                        owned=bool(self.transaction and envelope.get("transaction")==self.transaction)
                        rows=await asyncio.to_thread(networkmap,envelope)
                    except (ValueError,TypeError,KeyError,AttributeError,RecursionError,OverflowError):
                        if not self.changed.is_set():
                            self.map_error=True
                            if owned:
                                self.outcome="error"
                                self.map_deadline=0
                    else:
                        if not self.changed.is_set() and self.base==base:
                            self.maps.appendleft((time.time(),rows))
                            self.map_error=False
                            if owned:
                                self.outcome="received"
                                self.map_deadline=0
                    payload=envelope=None
                    del msg,evt
                    continue
                try:
                    capture_nodes=bool(self.rec.store.options.get("z2m_nodes"))
                    since=self.nodes_since
                    row = await asyncio.to_thread(parse,kind,evt.get("payload"),
                                                  evt.get("retain"),self.rec.radio.context(),base if capture_nodes else None)
                except (ValueError,TypeError,RecursionError,OverflowError):
                    row = None
                if self.changed.is_set() or base!=self.base:
                    return "connecting"
                del msg, evt
                if not row:
                    if kind=="info":
                        self.mode=None
                        self.info_snapshot={}
                    self.invalid.add(kind)
                    self.latest.pop(kind,None)
                    continue
                if since!=self.nodes_since and kind=="health":
                    row=clean(row)
                self.invalid.discard(kind)
                if kind=="info":
                    mode=row.get("health",{}).get("reset_on_check")
                    self.mode=mode if type(mode) is bool else None
                    self.info_snapshot=dict(row,network_ref=network_ref(base),at=time.time())
                if kind=="health":
                    row["reset_on_check"]=self.mode
                if kind=="info":
                    row["network_ref"]=network_ref(base)
                self.latest[kind] = dict(clean(row),received=time.time())
                if "mqtt" in row:
                    self.latest[kind]["mqtt"]=row["mqtt"]
                self.record(row)
        return "reconnecting"

    async def run(self, token, url):
        # A separate connection keeps MQTT envelopes out of HA event recording.
        async with ClientSession(timeout=ClientTimeout(total=30)) as session:
            while not self.rec.stop:
                self.changed.clear()
                if not self.base:
                    await self.changed.wait()
                    continue
                task = asyncio.create_task(self.listen(session,token,url))
                switch = asyncio.create_task(self.changed.wait())
                try:
                    await asyncio.wait((task,switch),return_when=asyncio.FIRST_COMPLETED)
                    if self.changed.is_set():
                        continue
                    try:
                        self.state = task.result()
                    except Exception:
                        self.state = "reconnecting"
                    self.latest.clear()
                    self.socket=None
                    self.challenge=None
                    try:
                        await asyncio.wait_for(self.changed.wait(),60 if self.state in ("denied","no_mqtt") else 15)
                    except TimeoutError:
                        pass
                finally:
                    task.cancel()
                    switch.cancel()
                    await asyncio.gather(task,switch,return_exceptions=True)
