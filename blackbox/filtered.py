"""Allowlisted GitHub projection. Unknown content has no passthrough path."""
import hashlib,hmac,re,secrets,math
from functools import lru_cache
if __package__:
    from .capture import SECRET,text
    from .radio import clean_sample,integer
    from .z2m import clean as bridge_sample
    from .vault import atomic
else:
    from capture import SECRET,text
    from radio import clean_sample,integer
    from z2m import clean as bridge_sample
    from vault import atomic

SOURCES={"states","entities","devices","areas","integrations","core","zigbee","errors"}
TYPES=set("state_changed call_service script_started automation_triggered automation_reloaded entity_registry_updated device_registry_updated scene_reloaded script_reloaded meter_poll_started meter_poll_returned system_log_event zha_event telegram_sent manual_mark air_curtain_mode_requested startup shutdown connected disconnected loss heartbeat checkpoint diagnostics".split())
ENUM=set("on off idle standby playing paused stopped unavailable unknown open closed opening closing home not_home locked unlocked heat cool auto fan heat_1 heat_2 fresh missing stale ok relay both disagree hot chickens_only quail_only Авто Ручной Отключено".split())
UNITS=set("°C °F % V W kW A mA Hz Wh kWh VA Pa hPa lx ppm dBm s ms min h В Вт кВт А кВт⋅ч".split())
def number(x):
    return type(x) in (float,int) and math.isfinite(x) and abs(x)<1e14

def iso(x):
    return x if isinstance(x,str) and re.fullmatch(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)?",x) else None

def word(x):
    return x if isinstance(x,str) and re.fullmatch('[a-z][a-z0-9_]{0,48}',x) and text(x)==x and not SECRET.search(x) else None

def code(msg):
    s=str(msg).lower()
    for p,label in [('did not respond','no_response'),('already running','already_running'),('timeout','timeout'),('timed out','timeout'),('unavailable','unavailable'),('unauthorized','auth_failed'),('потеря связи','offline'),('нет актуальных показаний','stale'),('не исполнена команда','command_failed'),('нулевая мощность','zero_power'),('расхождение состояния','state_mismatch')]:
        if p in s:return label
    return 'other'

class Filter:
    def __init__(self,root):
        p=root/'private'/'export_aliases'
        if not p.exists():atomic(p,secrets.token_bytes(32))
        self.key=p.read_bytes()
        if len(self.key)!=32:raise ValueError()
        self.entity=lru_cache(8192)(self._entity)
        self.alias=lru_cache(8192)(self._alias)

    def _alias(self,v):
        if v is None or v=="":return None
        return 'ref_'+hmac.new(self.key,str(v).lower().encode(),'sha256').hexdigest()[:20]

    def _entity(self,e):
        if not isinstance(e,str):return None
        if not re.fullmatch(r'[a-z_]+\.[a-z0-9_]{1,120}',e) or SECRET.search(e) or text(e)!=e or re.search(r'[a-f0-9]{12,}|(?:\d{1,3}_){3}\d|(?:[a-f0-9]{2}_){5}|[a-z0-9]{32,}',e):
            return self.alias(e)
        return e

    def state(self,row):
        if not isinstance(row,dict):return None
        e=row.get("entity_id","")
        uid=self.entity(e)
        st=row.get('state')
        a=row.get("attributes") or {}
        result=dict(entity_id=uid)
        for k in ('last_changed','last_updated','last_reported'):
            if iso(row.get(k)):result[k]=row[k]
        if uid!=e or not isinstance(st,str):return result
        if st in ENUM:result['state']=st
        elif e.endswith('_incident') and e.startswith("input_text."):
            result['state']=code(st) if st else 'clear'
        elif e.startswith(('sensor.','number.','input_number.','counter.')) and not re.search(r'latitude|longitude|phone|account|serial|address|postal|_id\b|_code|_pin',e) and re.fullmatch(r'-?\d{1,10}(?:\.\d{1,14})?',st):
            result['state']=st
        if a.get('unit_of_measurement') in UNITS:result['unit']=a['unit_of_measurement']
        if word(a.get('device_class')):result['device_class']=a['device_class']
        return result

    def network_ref(self,value):
        if isinstance(value,str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,4}",value):
            value=int(value,16)
        addr=integer(value,0,65535)
        return self.alias(str(addr) if addr is not None else value)

    def snapshot(self,src,row):
        if src=='states':return self.state(row)
        if not isinstance(row,dict):return {}
        if src=='errors':return self.error(row)
        if src=='core':
            version=str(row.get('version',''))
            return {'version':version} if re.fullmatch(r'[0-9.]{3,18}',version) else {}
        out={}
        if src=='entities':out['entity_id']=self.entity(row.get('entity_id'))
        for k in ('device_id','device_reg_id','area_id','config_entry_id','entry_id','ieee','nwk','id'):
            if row.get(k) is not None:out[k]=self.alias(row[k])
        for k in ('domain','platform'):
            if word(row.get(k)):out[k]=row[k]
        for k in ('lqi','rssi','available','quirk_applied'):
            if number(row.get(k)) or type(row.get(k)) is bool:out[k]=row[k]
        if iso(row.get('last_seen')):out['last_seen']=row['last_seen']
        if src=='zigbee':
            if row.get('nwk') is not None:out['nwk']=self.network_ref(row['nwk'])
            if type(row.get('active_coordinator')) is bool:
                out['active_coordinator']=row['active_coordinator']
            for k in ('neighbors','routes'):
                out[k]=[]
                for x in (row.get(k) or []):
                    if not isinstance(x,dict):continue
                    item={f:self.network_ref(x[f]) for f in ('nwk','dest_nwk','dst_nwk','next_hop','destination') if f in x}
                    if 'ieee' in x:item['ieee']=self.alias(x['ieee'])
                    lqi=integer(x.get('lqi'),0,255)
                    if lqi is not None:item['lqi']=lqi
                    status=x.get('route_status')
                    if status in ('Active','Discovery_Underway','Discovery_Failed','Inactive','Validation_Underway'):
                        item['route_status']=status
                    out[k].append(item)
        return out

    def error(self,row):
        out={'category':code(row.get('message')),'logger':self.alias(str(row.get('name','')))}
        for k in ('count','timestamp','first_occurred'):
            if number(row.get(k)):out[k]=row[k]
        return out

    def event(self,kind,raw):
        if kind=='z2m_bridge':
            return kind,bridge_sample(raw)
        if kind=='zha_radio':
            return kind,clean_sample(raw)
        if kind not in TYPES:kind='other'
        data=raw.get('data') or {}
        ctx=raw.get('context') or {}
        out={}
        result=dict(format=4,occurred=iso(raw.get('occurred')),context={k:self.alias(ctx[k]) for k in ('id','parent_id') if ctx.get(k)},data=out)
        if kind=='state_changed':
            for k in ('old_state','new_state'):out[k]=self.state(data.get(k))
        if kind=='call_service':
            for k in ('domain','service'):out[k]=word(data.get(k))
            args=data.get('service_data') or {}
            for k in ('device_id','ieee','area_id'):
                if k in args:
                    vals=args[k] if isinstance(args[k],list) else [args[k]]
                    out[k]=[self.alias(v) for v in vals if isinstance(v,str)]
            for k in ('brightness','temperature','percentage','cluster_id','endpoint_id','command'):
                if number(args.get(k)):out[k]=args[k]
        else:args={}
        ids=data.get('entity_id') or args.get('entity_id')
        if ids:out['entity_id']=[self.entity(i) for i in ids] if isinstance(ids,list) else self.entity(ids)
        if kind in ('meter_poll_started','meter_poll_returned') and data.get('phase') in ('L1','L2','L3'):
            out['phase']=data['phase']
            for k in ('current_reported','voltage_reported','power_reported','current_rx','voltage_rx','power_rx'):
                out[k]=data.get(k) if number(data.get(k)) else None
        if kind=='zha_event':
            out.update(device_id=self.alias(data.get('device_id')),ieee=self.alias(data.get('device_ieee')),command=word(data.get('command')))
        if kind=='system_log_event':out.update(self.error(data))
        if kind=='loss' and number(raw.get('count')):result['count']=raw['count']
        return kind,result
