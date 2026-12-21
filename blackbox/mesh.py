"""Passive topology from one ZHA snapshot or a Zigbee2MQTT raw network map.
Active next-hop tables, older entries and neighbour hypotheses stay separate.
"""
from collections import defaultdict, deque
from contextlib import closing
import hashlib
import json
import re
import time
if __package__:
    from .archive import decode, read
    from .paths import addr, label, units
    from .radio import integer
    from .capture import text
else:
    from archive import decode, read
    from paths import addr, label, units
    from radio import integer
    from capture import text


def networkmap(envelope):
    """Project a raw map to local fields. The reporting device is link.target."""
    data=envelope.get("data") or {}
    if envelope.get("status")!="ok" or data.get("type")!="raw":
        raise ValueError()
    value=data["value"]
    rows, by_id = [], {}
    if len(value["nodes"])>512 or len(value["links"])>8192:
        raise ValueError()
    def key(node):
        uid=node["ieeeAddr"]
        if not isinstance(uid,str) or not re.fullmatch("0x[0-9a-fA-F]{16}",uid):
            raise ValueError()
        return hashlib.sha256(uid.lower().encode()).hexdigest()[:24]
    for node in value["nodes"]:
        uid=key(node)
        if uid in by_id:
            raise ValueError()
        row=dict(device_reg_id=uid, nwk=addr(node.get("networkAddress")),
                 device_type=node.get("type"),name=text(str(node.get("friendlyName") or "Zigbee")[:100]),
                 neighbors=[],routes=[])
        by_id[uid]=row
        rows.append(row)
    for link in value["links"]:
        src,dst=link.get("source") or {},link.get("target") or {}
        if not src.get("ieeeAddr") or not dst.get("ieeeAddr"):
            continue
        tx,rx=by_id.get(key(src)),by_id.get(key(dst))
        if (not tx or not rx or tx["nwk"] is None or rx["nwk"] is None or
            tx["nwk"]!=addr(src.get("networkAddress")) or rx["nwk"]!=addr(dst.get("networkAddress"))):
            continue
        rx["neighbors"].append(dict(nwk=tx["nwk"],lqi=integer(link.get("lqi",link.get("linkquality")),0,255)))
        for route in link.get("routes") or []:
            if (route.get("status") in ("ACTIVE","Active") and
                    addr(route.get("nextHopAddress"))==tx["nwk"]):
                rx["routes"].append(dict(dest_nwk=addr(route.get("destinationAddress")),
                                         next_hop=tx["nwk"],route_status="Active"))
    if not rows:
        raise ValueError()
    return rows


class Graph:
    def __init__(self, rows):
        dev=units(rows)
        if not dev or len(dev)>512:
            raise ValueError()
        addresses={}
        self.nodes={}
        for uid,d in dev.items():
            n=addr(d["nwk"])
            if n>=0xfff8:
                continue
            addresses[n]=uid if n not in addresses else None
            self.nodes[uid]=dict(id=uid,name=label(d),nwk=n,offline=d.get("available") is False,
                role="coordinator" if not n else "router" if d.get("device_type")=="Router"
                else "end" if d.get("device_type")=="EndDevice" else "unknown")
        self.coordinator=addresses.get(0)
        self.edges={}
        self.forward=defaultdict(set)
        self.next=defaultdict(set)
        self.ambiguous=sum(v is None for v in addresses.values())
        for uid,node in self.nodes.items():
            d=dev[uid]
            if addresses[node["nwk"]]!=uid:
                continue
            for item in d.get("neighbors") or []:
                if not isinstance(item,dict):
                    continue
                sender=addresses.get(addr(item.get("nwk")))
                if not sender or sender==uid:
                    continue
                # A stale neighbour cache can reference a reassigned short address.
                before,now=item.get("ieee"),dev[sender].get("ieee")
                if before and now and str(before).lower()!=str(now).lower():
                    continue
                self.edges[sender,uid]=integer(item.get("lqi"),0,255)
                self.forward[sender].add(uid)
            for item in d.get("routes") or []:
                if not isinstance(item,dict) or item.get("route_status")!="Active":
                    continue
                dest=addresses.get(addr(item.get("dest_nwk",item.get("dst_nwk",item.get("destination")))))
                if dest and dest!=uid:
                    self.next[uid,dest].add(addresses.get(addr(item.get("next_hop"))))
            if len(self.edges)>8192 or len(self.next)>16384:
                raise ValueError()

    def trace(self, origin, dest):
        if not origin or not dest or origin not in self.nodes or dest not in self.nodes:
            return [],"missing"
        path=[origin]
        while path[-1]!=dest:
            if len(path)>32:
                return path,"limit"
            if len(path)>1 and self.nodes[path[-1]]["role"]=="end":
                return path,"end_device"
            hops=self.next.get((path[-1],dest),set())
            if not hops:
                return path,"no_entry"
            if len(hops)>1:
                return path,"conflict"
            hop=next(iter(hops))
            if not hop:
                return path,"missing"
            if hop in path:
                return path,"loop"
            path.append(hop)
        return path,"complete"

    def segment(self, path):
        return dict(ids=path,names=[self.nodes[k]["name"] for k in path],
                    values=[[self.edges.get((a,b)),self.edges.get((b,a))]
                            for a,b in zip(path,path[1:])])

    def candidates(self, origin, dest, exclude):
        # A short directed chain of neighbours is only a hypothesis. Require
        # known routers for intermediate hops and never use an offline node.
        if (not origin or not dest or self.nodes[origin]["offline"] or
                self.nodes[dest]["offline"]):
            return []
        pending=deque([[origin]])
        out=[]
        # Bound both frontier and depth on densely connected networks.
        budget=4000
        while pending and budget>0:
            path=pending.popleft()
            if len(path)>8:
                continue
            for k in sorted(self.forward.get(path[-1],())):
                budget-=1
                if budget<0:
                    break
                if k in path or self.nodes[k]["offline"]:
                    continue
                new=path+[k]
                if k==dest:
                    if tuple(new) not in exclude:
                        out.append(self.segment(new))
                        if len(out)==3:
                            return out
                elif self.nodes[k]["role"]=="router":
                    pending.append(new)
        return out

    def choose(self,reverse):
        def rank(k):
            a,b=(k,self.coordinator) if reverse else (self.coordinator,k)
            ids,why=self.trace(a,b)
            return (why=="complete",len(ids),len(self.forward.get(k,())))
        return max((k for k in self.nodes if k!=self.coordinator),key=rank,default=None)


def build_view(snapshots, target=None, reverse=False, stop=None):
    it=iter(snapshots)
    first=next(it,None)
    if first is None:
        return dict(nodes=[])
    observed,rows=first
    g=Graph(rows)
    target=target or g.choose(reverse)
    if target and (target not in g.nodes or target==g.coordinator):
        raise ValueError()
    a,b=(target,g.coordinator) if reverse else (g.coordinator,target)
    path,reason=g.trace(a,b)
    exclude={tuple(path)} if reason=="complete" else set()
    prior=[]
    checked=1
    truncated=False
    start=time.monotonic()
    for ts,older in it:
        if checked>=1000 or time.monotonic()-start>3 or (stop and stop()):
            truncated=True
            break
        checked+=1
        if not a or not b:
            break
        try:
            graph=Graph(older)
        except ValueError:
            continue
        if graph.coordinator!=g.coordinator:
            continue
        old,why=graph.trace(a,b)
        if why=="complete" and tuple(old) not in exclude:
            exclude.add(tuple(old))
            prior.append(dict(at=ts,**graph.segment(old)))
            if len(prior)==3:
                truncated=True
                break
    return dict(observed=observed,nodes=list(g.nodes.values()),coordinator=g.coordinator,
                links=[[u,v,q] for (u,v),q in g.edges.items()],target=target,reverse=reverse,
                path=g.segment(path),reason=reason,prior=prior,checked=checked,truncated=truncated,
                possible=g.candidates(a,b,exclude),ambiguous=g.ambiguous)


def zha_map(store, target, reverse, hours, stop=None):
    cutoff=time.time()-hours*3600
    with closing(read(store)) as db:
        data=db.execute("SELECT observed,payload FROM versions INDEXED BY bysource "
                        "WHERE source='zigbee' ORDER BY id DESC LIMIT 1001")
        def snapshots():
            for i,(ts,raw) in enumerate(data):
                if i and ts<cutoff:
                    return
                rows=decode(raw)
                if not units(rows):
                    if i==0:
                        return
                    continue
                yield ts,rows
        return build_view(snapshots(),target,reverse,stop)
