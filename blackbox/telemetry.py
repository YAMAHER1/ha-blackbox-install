"""Bounded local projections. Never copy a config, endpoint, payload or topic verbatim."""
import math
import re
from itertools import islice

if __package__:
    from .observation import IEEE
    from .capture import text
else:
    from observation import IEEE
    from capture import text


def obj(v):
    return v if isinstance(v, dict) else {}


def rows(v, limit=512):
    return (x for x in v[:limit] if isinstance(x, dict)) if isinstance(v, list) else ()


def number(n):
    return type(n) in (float, int) and abs(n) <= 2**53 and math.isfinite(n)


def short(v):
    if isinstance(v, str) and len(v) <= 96 and re.fullmatch(r"[\w .:+()/@-]+", v):
        return text(v)
    if number(v) or type(v) is bool:
        return v


def fields(d, keys):
    return {k: val for k in keys.split() if (val := short(obj(d).get(k))) is not None}


def cluster_list(value):
    items = value if isinstance(value, (list, dict)) else []
    return [v for k in islice(items, 96) if (v := short(k)) is not None]


def endpoints(raw):
    result = {}
    for key, desc in islice(obj(raw).items(), 64):
        if not str(key).isdigit() or len(str(key)) > 3 or not isinstance(desc, dict):
            continue
        ep = fields(desc, "profile_id device_type")
        for side in ("input", "output"):
            ep[side] = cluster_list(desc.get(side+"_clusters", obj(desc.get("clusters")).get(side)))
        if isinstance(desc.get("configured_reportings"), list):
            ep["reports"] = [fields(x, "cluster attribute minimum_report_interval maximum_report_interval reportable_change")
                             for x in rows(desc["configured_reportings"], 48)]
        if isinstance(desc.get("bindings"), list):
            ep["bindings"] = [{"cluster": short(x.get("cluster")), "target": fields(x.get("target"), "type ieee_address endpoint id")}
                              for x in rows(desc["bindings"], 32)]
        result[str(key)] = ep
    return result


def zha_structure(device):
    # The raw 'signature' key is normally secret. Only reconstruct this structural subset.
    result = fields(device, "manufacturer_code sw_version hw_version")
    if isinstance(device.get("signature"), dict):
        result["signature"] = {"endpoints": endpoints(device["signature"].get("endpoints"))}
    features = device.get("exposes_features")
    if isinstance(features, (dict, list)):
        result["exposes_features"] = cluster_list(features)
    elif type(features) is bool:
        result["exposes_features"] = features
    return result


def bridge_details(kind, data):
    if kind == "health":
        out = {}
        for section, keys in (("mqtt", "connected queued published received"),
                              ("os", "memory_percent memory_used_mb"), ("process", "memory_rss_mb memory_percent")):
            out[section] = {k: v for k, v in fields(data.get(section), keys).items()
                            if number(v) or type(v) is bool}
        return out
    cfg = obj(data.get("config"))
    coord = obj(data.get("coordinator"))
    avail = obj(cfg.get("availability"))
    result = fields(data, "version restart_required permit_join permit_join_end")
    for key in ("zigbee_herdsman", "zigbee_herdsman_converters"):
        result[key] = short(obj(data.get(key)).get("version"))
    result.update(adapter=short(coord.get("type")), revision=short(obj(coord.get("meta")).get("revision")),
                  health=fields(cfg.get("health"), "interval reset_on_check"),
                  availability=fields(avail, "enabled"),
                  advanced=fields(cfg.get("advanced"), "cache_state cache_state_persistent cache_state_send_on_startup last_seen"))
    for name in ("active", "passive"):
        result["availability"][name] = fields(avail.get(name), "timeout backoff pause_on_backoff_gt")
    return result


def capabilities(raw):
    out = []
    def visit(items, depth):
        if depth > 4:
            return
        for item in rows(items, 128):
            if len(out) >= 128:
                return
            entry = fields(item, "property type endpoint access unit")
            if "property" in entry:
                out.append(entry)
            visit(item.get("features"), depth+1)
    visit(raw, 0)
    return out


def inventory(kind, data):
    # Return aliases separately. They live only in RAM for exact subscriptions.
    if not isinstance(data, list):
        raise ValueError()
    items, names, duplicates = [], {}, set()
    for x in rows(data):
        if kind == "groups":
            if type(x.get("id")) is int:
                items.append(dict(id=x["id"], members=[fields(m, "ieee_address endpoint")
                             for m in rows(x.get("members"), 128)]))
            continue
        addr = str(x.get("ieee_address", "")).lower()
        if not IEEE.fullmatch(addr):
            continue
        entry = fields(x, "type model_id manufacturer manufacturer_id power_source software_build_id interview_state disabled supported")
        definition = obj(x.get("definition"))
        entry.update(address=addr, definition=fields(definition, "vendor model"),
                     exposes=capabilities(definition.get("exposes")), endpoints=endpoints(x.get("endpoints")))
        items.append(entry)
        name = x.get("friendly_name")
        if (isinstance(name, str) and re.fullmatch(r"[\w .-]{1,80}", name)
                and name == name.strip() and name not in ("bridge", ".", "..")):
            if name in names.values() or addr in names:
                duplicates.add(name)
                duplicates.add(names.get(addr))
            names[addr] = name
    return dict(items=items, partial=len(items) != len(data)), {a:n for a,n in names.items() if n not in duplicates}


def bridge_event(data):
    item = obj(obj(data).get("data"))
    addr = str(item.get("ieee_address", "")).lower()
    kind = obj(data).get("type")
    if IEEE.fullmatch(addr) and kind in ("device_joined", "device_announce", "device_leave", "device_interview"):
        return dict(address=addr, kind=kind, **fields(item, "status"))


MEASUREMENTS = ("temperature", "humidity", "pressure", "co2", "illuminance", "voltage",
                "battery", "power", "current", "energy", "linkquality", "voc", "pm25")


def sample(kind, data):
    if kind == "availability":
        state = obj(data).get("state") if isinstance(data, dict) else data
        return {"availability": state} if state in ("online", "offline") else None
    d = obj(data)
    result = {k: d[k] for k in MEASUREMENTS if number(d.get(k))}
    for key in ("state", "state_l1", "state_l2", "state_l3", "state_l4"):
        if d.get(key) in ("ON", "OFF", "TOGGLE"):
            result[key] = d[key]
    return result or None



def recent_messages(raw, topic):
    """Deduplicate shared HA entity subscriptions. Never infer live traffic from this cache."""
    import json
    from datetime import datetime
    names = {topic: "reading", topic+"/availability": "availability", topic+"/set": "set"}
    found = {}
    for entry in rows(obj(raw).get("entities"), 64):
        for direction in ("subscriptions", "transmitted"):
            for subscription in rows(entry.get(direction), 32):
                for message in rows(subscription.get("messages"), 10):
                    name = message.get("topic", subscription.get("topic"))
                    if not isinstance(name, str) or name not in names:
                        continue
                    payload = message.get("payload")
                    if not isinstance(payload, str) or len(payload)>16384:
                        continue
                    try:
                        dt = datetime.fromisoformat(message["time"])
                        if dt.tzinfo is None:
                            continue
                        stamp = round(dt.timestamp(), 2)
                        data = payload if payload in ("online", "offline") else json.loads(payload)
                    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, OSError):
                        continue
                    values = sample(names[name], data)
                    if values:
                        found[stamp,names[name],direction] = dict(reported=stamp, kind=names[name],
                              retained=message.get("retain") is True, values=values, direction=direction)
    return [found[key] for key in sorted(found)[-30:]]
