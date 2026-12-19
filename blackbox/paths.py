"""Read stored ZHA tables for a pair of devices, without polling the network."""
import re
import time
from contextlib import closing
if __package__:
    from .archive import decode, read
    from .radio import integer
else:
    from archive import decode, read
    from radio import integer


def addr(v):
    if isinstance(v, str) and re.fullmatch(r"0[xX][a-fA-F0-9]{1,4}", v):
        return int(v, 16)
    return integer(v, 0, 65535)


def units(rows):
    if not isinstance(rows, list):
        return {}
    return {item["device_reg_id"]: item for item in rows
            if isinstance(item, dict) and isinstance(item.get("device_reg_id"), str)
            and addr(item.get("nwk")) is not None}


def lqi(receiver, sender):
    for item in receiver.get("neighbors") or []:
        if isinstance(item, dict) and addr(item.get("nwk")) == addr(sender.get("nwk")):
            return integer(item.get("lqi"), 0, 255)
    return None


def entry(origin, destination):
    for r in origin.get("routes") or []:
        if not isinstance(r, dict):
            continue
        target = r.get("dest_nwk", r.get("dst_nwk", r.get("destination")))
        if addr(target) != addr(destination["nwk"]):
            continue
        return r
    return {}


def route(origin, destination, via):
    r = entry(origin, destination)
    if not r:
        return "no_entry"
    hop = addr(r.get("next_hop"))
    if r.get("route_status") != "Active":
        return "discovery" if r.get("route_status") == "Discovery_Underway" else "not_active"
    return ("via" if hop == addr(via["nwk"]) else
            "direct" if hop == addr(destination["nwk"]) else
            "unknown" if hop is None else "other")


def neighbor_signature(device):
    # Compare like for like. Reordering the same set is not a new observation.
    return frozenset((addr(item.get("nwk")), integer(item.get("lqi"),0,255))
                     for item in device.get("neighbors") or [] if isinstance(item,dict))


def label(device):
    return str(device.get("user_given_name") or device.get("name")
               or device.get("model") or "Zigbee")[:100]


def pair(devs, target, via):
    a, b = devs.get(target), devs.get(via)
    coordinator = next((x for x in devs.values() if x.get("active_coordinator") is True
                        or addr(x.get("nwk")) == 0), None)
    if not a or not b:
        return {"route": "missing_node"}
    hop = addr(entry(coordinator or {},a).get("next_hop"))
    node = next((x for x in devs.values() if addr(x["nwk"]) == hop),None)
    return dict(route=route(coordinator, a, b) if coordinator else "unknown",
                next_hop=label(node) if node else None,
                via_route=route(b, a, b), at_target=lqi(a,b), at_via=lqi(b,a),
                target_neighbors=len(a.get("neighbors") or []),
                via_neighbors=len(b.get("neighbors") or []),
                last_seen=str(a.get("last_seen") or "")[:40])


def history(store, target=None, via=None, hours=12):
    if hours not in (1, 3, 12, 24, 72) or bool(target) != bool(via):
        raise ValueError()
    since = time.time() - hours * 3600
    with closing(read(store)) as db:
        query = ("SELECT observed,payload FROM versions INDEXED BY bysource "
                 "WHERE source='zigbee' ORDER BY id DESC LIMIT ?")
        rows = db.execute(query, (1001 if target else 1,))
        out = []
        tables = {target:set(), via:set()}
        truncated = False
        for ts, raw in rows:
            if target and ts < since:
                break
            if len(out) >= 1000:
                truncated = True
                break
            devices = units(decode(raw))
            if not target:
                return dict(observed=ts, devices=[
                    dict(id=k, name=label(v),
                         nwk=addr(v["nwk"])) for k,v in devices.items()])
            for key in tables:
                if key in devices and devices[key].get("neighbors"):
                    tables[key].add(neighbor_signature(devices[key]))
            out.append(dict(observed=ts, **pair(devices, target, via)))
        return (dict(samples=out[::-1], truncated=truncated,
                     target_tables=len(tables[target]),via_tables=len(tables[via]),
                     last_seen_count=len({r["last_seen"] for r in out if r.get("last_seen")}))
                if target else dict(observed=None, devices=[]))
