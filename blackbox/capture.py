"""Record HA events and readable snapshots. Omit credentials at the input boundary."""
import asyncio
import json
import re
import time
from pathlib import Path
import yaml

SECRET=re.compile(r"(?i)(?:^|[_\s.-])(?:passwords?|passwd|passphrase|pwd|token|apikey|api_key|key|secret|authorization|cookie|credentials?|pin|access_code|refresh_token|auth|private_key|client_secret|webhook_id|webhook_url|session_id|encryption_key|psk|install_code|network_key|link_key|backup_key|otp|signature|jwt)(?:$|[_\s.-])|(?:password|accessToken|apiKey|clientSecret|privateKey)$")
HIDDEN="[секрет исключён]"
PEM=re.compile(r"-----BEGIN [^-\n]*PRIVATE KEY-----.*?(?:-----END [^-\n]*PRIVATE KEY-----|\Z)",re.S)
TOKEN=re.compile(r"(?i)(?:github_pat_|gh[pousr]_|sk-|xox[baprs]-)[\w-]{12,}|eyJ[\w-]{6,}\.[\w-]+\.[\w-]+|\b\d{6,}:[\w-]{25,}|(?:Bearer|Basic)\s+\S+|BB2\.[\w=-]{30,}")
INLINE=re.compile(r"""(?i)(["']?(?:[\w-]{0,64}[_-])?(?:pass(?:word|wd|phrase)|pwd|api[_-]?key|token|secret|auth(?:orization)?|cookie|signature|private[_-]?key|webhook_id|access_code|psk|jwt)["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|[^,\r\n&;}\]]+)""")
URL=re.compile(r"(?i)(://)[^/\s@]+@|(/api/webhook/|/bot)[^/?\s]+")
def text(s):
    if len(s)<5: return s
    s=PEM.sub(HIDDEN,s)
    s=TOKEN.sub(HIDDEN,s)
    s=URL.sub(lambda m:(m[1] or m[2])+HIDDEN,s)
    if ":" not in s and "=" not in s:return s
    return INLINE.sub(lambda m:m[1]+HIDDEN,s)

def scrub(v,depth=0):
    if depth>64:
        return "[глубина превышена]"
    if isinstance(v,dict):
        secret_entity=SECRET.search(str(v.get("entity_id","")))
        return {text(str(k)):HIDDEN if (SECRET.search(str(k)) or k=="code" or
                (secret_entity and k in ("state","old_state","new_state","attributes","value"))) else scrub(x,depth+1)
                for k,x in v.items()}
    if isinstance(v,list):
        return [scrub(x,depth+1) for x in v]
    if isinstance(v,str):
        return text(v)
    return v

def event(raw):
    kind=raw["event_type"]
    data=raw.get("data") or {}
    if not isinstance(kind,str) or not isinstance(data,dict):
        raise ValueError()
    return text(kind),dict(format=4,occurred=raw.get("time_fired"),origin=raw.get("origin"),
                           context=scrub(raw.get("context")),data=scrub(data))

def dump(x):
    return json.dumps(x,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()

def yaml_source(raw):
    node=yaml.compose(raw,Loader=yaml.SafeLoader)
    if node is None:
        return "",[]
    includes=[]
    seen=set()
    def visit(n,depth=0):
        if depth>64:
            raise ValueError()
        if id(n) in seen:
            return
        seen.add(id(n))
        if isinstance(n,yaml.MappingNode):
            for i,(k,x) in enumerate(n.value):
                if not isinstance(k,yaml.ScalarNode):
                    raise ValueError()
                if SECRET.search(k.value) or k.value=="code":
                    n.value[i]=(k,yaml.ScalarNode("tag:yaml.org,2002:str",HIDDEN))
                else:
                    visit(x,depth+1)
        elif isinstance(n,yaml.SequenceNode):
            for x in n.value:
                visit(x,depth+1)
        elif n.tag.startswith("!include"):
            includes.append((n.tag,n.value))
        elif n.tag in ("!secret","!env_var"):
            n.value=HIDDEN
            n.tag="tag:yaml.org,2002:str"
        else:
            n.value=text(n.value)
    visit(node)
    return text(yaml.serialize(node,allow_unicode=True)),includes

def files(root):
    root=Path(root)
    out={}
    def read(rel,depth=0):
        p=root/rel
        if rel in out:
            return
        if depth>12 or len(out)>=1024:
            out["limits"]={"status":"incomplete"}
            return
        if Path(rel).is_absolute() or any(x.startswith(".") or x.lower() in ("ssl","private","media","backups","secrets.yaml","secrets.yml") for x in Path(rel).parts):
            return
        try:
            if any(x.is_symlink() or getattr(x,"is_junction",lambda:False)() for x in (p,*p.parents)) or not p.resolve().is_relative_to(root.resolve()):
                raise ValueError()
            if p.is_dir():
                out[rel]={"status":"directory"}
                for sub in sorted(p.iterdir()):
                    if sub.is_dir() or sub.suffix.lower() in (".yaml",".yml"):
                        read(sub.relative_to(root).as_posix(),depth+1)
                return
            if p.suffix.lower() not in (".yaml",".yml") or not p.is_file() or p.stat().st_nlink!=1 or p.stat().st_size>8*1024**2:
                raise ValueError()
            body,children=yaml_source(p.read_bytes())
            out[rel]=dict(status="ok",yaml=body)
            for tag,name in children:
                if not Path(name).is_absolute() and ".." not in Path(name).parts:
                    read((p.parent/name).relative_to(root).as_posix(),depth+1)
        except (ValueError,OSError,RecursionError,yaml.YAMLError,UnicodeError):
            out[rel]={"status":"unavailable"}
    for f in ("configuration.yaml","automations.yaml","scripts.yaml","scenes.yaml"):
        read(f)
    return out

SOURCES={
 "states":"get_states","entities":"config/entity_registry/list","devices":"config/device_registry/list",
 "areas":"config/area_registry/list","integrations":"config_entries/get","core":"get_config",
 "zigbee":"zha/devices","errors":"system_log/list","services":"get_services",
 "floors":"config/floor_registry/list","labels":"config/label_registry/list",
 "repairs":"repairs/list_issues","zha_groups":"zha/groups"}
WATCH=("entity_registry_updated","device_registry_updated","automation_reloaded","script_reloaded","scene_reloaded","config_entry_discovered","area_registry_updated","floor_registry_updated","label_registry_updated","repairs_issue_registry_updated")

def project(src,rows):
    if src in ("labels","floors","repairs","zha_groups"):
        if __package__:
            from .telemetry import rows as records, fields
        else:
            from telemetry import rows as records, fields
        keys={"floors":"floor_id name level", "labels":"label_id name",
              "repairs":"domain severity is_fixable is_persistent ignored ignored_version created translation_key breaks_in_ha_version",
              "zha_groups":"group_id name"}[src]
        if isinstance(rows,dict):
            rows=rows.get("issues" if src=="repairs" else "groups")
        if not isinstance(rows,list):
            raise ValueError()
        result=[]
        for row in records(rows,2048):
            item=fields(row,keys)
            if src=="zha_groups":
                item["members"]=[{**fields(x,"ieee endpoint_id"),**fields(x.get("device"),"ieee device_reg_id")} for x in records(row.get("members"))]
            result.append(item)
        return result
    if src=="services":
        if not isinstance(rows,dict):
            return []
        return sorted(text(domain+"."+name) for domain,group in rows.items() if isinstance(group,dict)
                      for name in group if re.fullmatch(r"[a-z0-9_]{1,80}\.[a-z0-9_]{1,100}",domain+"."+name))[:10000]
    if src=="integrations":
        return scrub([{k:v for k,v in x.items() if k in ("entry_id","domain","title","state","source","disabled_by","version","minor_version","reason","pref_disable_new_entities")} for x in rows])
    if src=="core":
        return scrub({k:v for k,v in rows.items() if k in ("version","components","time_zone","unit_system","state","safe_mode")})
    if src=="zigbee":
        if __package__:
            from .telemetry import zha_structure
        else:
            from telemetry import zha_structure
        return [{**scrub({k:v for k,v in x.items() if k in ("ieee","nwk","manufacturer","model","name","quirk_applied","quirk_class","power_source","lqi","rssi","last_seen","available","device_type","active_coordinator","neighbors","routes","device_reg_id","area_id","user_given_name")}), **zha_structure(x)} for x in rows if isinstance(x,dict)]
    return scrub(rows)

async def watch(rec,ws,replies,dirty,devices,root=Path("/config")):
    if __package__:
        from .modules import from_snapshot
        from .autowatch import load_view
    else:
        from modules import from_snapshot
        from autowatch import load_view
    number=99
    while True:
        dirty.clear()
        snapshots={}
        unavailable={}
        times={}
        for src,cmd in SOURCES.items():
            if src in ("zigbee","zha_groups") and getattr(getattr(rec,"radio",None),"source",None)=="absent":
                continue
            number+=1
            future=replies[number]=asyncio.get_running_loop().create_future()
            try:
                await ws.send_json(dict(id=number,type=cmd))
                rows=await asyncio.wait_for(future,20)
                if src=="integrations" and hasattr(rec,"radio"):
                    rec.radio.integrations(rows)
                if rows is None:
                    unavailable[src]="no_data_or_access"
                    continue
                times[src]=time.time()
                if src=="entities":
                    devices.clear()
                    devices.update({x["entity_id"]:x["device_id"] for x in rows if x.get("device_id")})
                snapshots[src]=await asyncio.to_thread(lambda:dump(project(src,rows)))
                if src=="states":
                    if hasattr(rec,"radio") and rec.radio.sensor:
                        sensor=rec.radio.sensor
                        rec.radio.sensor_report(next((x for x in rows if x.get("entity_id")==sensor),
                                                     {"entity_id":sensor,"state":None}))
                    versions={x["entity_id"]:x["attributes"]["installed_version"] for x in rows
                        if x["entity_id"].startswith("update.") and (x.get("attributes") or {}).get("installed_version")}
                    snapshots["versions"]=dump(scrub(versions))
                    if not versions:
                        unavailable["versions"]="no_update_entities"
                    if not any(x.get("last_reported") for x in rows):
                        unavailable["last_reported"]="not_exposed"
                if src=="zigbee" and not any(x.get("routes") or x.get("neighbors") for x in rows):
                    unavailable["zigbee_tables"]="empty"
                del rows
            except (TimeoutError,ValueError,TypeError,KeyError,AttributeError,RecursionError) as e:
                if src=="integrations" and hasattr(rec,"radio"):
                    rec.radio.integrations(None)
                unavailable[src]=type(e).__name__
            finally:
                replies.pop(number,None)
        try:
            snapshots["yaml"]=await asyncio.to_thread(lambda:dump(files(root)))
        except Exception as e:
            unavailable["yaml"]=type(e).__name__
        try:
            bridge=getattr(rec,"bridge",None)
            base=bridge.base if bridge else ""
            opts=getattr(getattr(rec,"store",None),"options",{})
            flags={k:bool(opts.get(k)) for k in ("trace_capture","z2m_nodes","z2m_inventory","auto_diagnostics")}
            flags.update(bridge=bool(base),entry_stream=getattr(rec,"entry_stream",None))
            snapshots["collection"]=dump(flags)
            if hasattr(bridge,"catalog"):
                snapshots["z2m_inventory"]=dump(bridge.catalog if base and opts.get("z2m_inventory") else {})
                snapshots["z2m_info"]=dump(bridge.info_snapshot if base else {})
            if hasattr(bridge,"auto") and "states" in snapshots and "entities" in snapshots:
                try:
                    network=bridge.maps[0][1] if bridge.maps and time.time()-bridge.maps[0][0]<3600 else []
                    fleet,states=await asyncio.to_thread(load_view,snapshots,network,opts)
                    if opts is rec.store.options and bridge.base==base and rec.online:
                        summary=bridge.auto.snapshot(fleet,states,times["states"])
                        snapshots["auto_watch"]=dump(summary)
                except (ValueError,TypeError,AttributeError,KeyError,RecursionError,OverflowError):
                    unavailable["auto_watch"]="limited"
            rows=await asyncio.to_thread(from_snapshot,snapshots,unavailable,base)
            if base:
                sample=next((m.get("lqi") for m in rows if m["key"]=="zigbee2mqtt"),None)
                bridge.report_links(base,sample,times.get("states"))
            snapshots["coverage"]=dump(rows)
        except (ValueError,TypeError,AttributeError,KeyError,RecursionError) as e:
            unavailable["coverage"]=type(e).__name__
        if rec.online and not rec.stop:
            rec.emit("checkpoint",(snapshots,times,unavailable))
        try:
            await asyncio.wait_for(dirty.wait(),300)
            await asyncio.sleep(3)
        except TimeoutError:
            pass
