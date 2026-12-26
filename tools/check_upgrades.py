"""Offline upgrade smoke test. Run from a full checkout with python -m tools.check_upgrades.

Only use the pinned project revisions below. No Supervisor or production DB access.
"""

from pathlib import Path
import ast, io, json, os, re, subprocess as sp, sys, tempfile, zipfile

import yaml
from blackbox.main import Store
from blackbox.panel import Job
from blackbox.archive import assemble
from blackbox.overview import build


def tree(v):
    raw = sp.check_output(["git", "archive", "--format=zip", v, "blackbox"])
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        return {
            k[9:]: z.read(k).decode("utf-8-sig")
            for k in z.namelist()
            if k.endswith((".py", ".yaml", ".html", ".js"))
        }


def contract(src):
    files = set(src)
    api = set(re.findall(r'app.router.add_(\w+)\(["' + "']([^\"']+)", src["panel.py"]))
    cfg = yaml.safe_load(src["config.yaml"])
    db = src["main.py"]
    tables = set(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", db))
    names = {
        k + ":" + n.name
        for k, v in src.items()
        if k.endswith(".py")
        for n in ast.parse(v).body
        if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    }
    ui = set(re.findall(r'\bid="([^"]+)"', src["ui.html"] + src.get("advanced.html", "")))
    return (files, api, set(cfg["schema"]), tables, names, ui)


PINNED = {
    "v0.8.6": "57a3891d03bfda1d2f5d6299e20ef3b98d0db2e4",
    "v0.8.7": "e1f9b2f6fe99ee6be9ad2ce42e6878fad363a31f",
    "v0.8.8": "f27f06b3298a9c354003953466fbf6fcdc7f6e44",
    "v0.8.9": "0d6cf1bc6ccc7fd9cdb0b04dc807a9452df5308e",
    "v0.8.10": "cdff394e45f5ae5c0aab598f33c77f6406eff7a0",
    "v0.8.11": "1f877e25a2b968f4b66b15eadb44e8ca6db3c8d3",
    "v0.8.13": "84e11a493702b1224143fc2e05bae1e9806cff3a",
    "v0.8.14": "a8591dfaf9b4a753e2a56d1f649a24142395a01b",
    "v0.8.15": "836434b0d94177c36f6291a96b6a688bb080476a",
    "v0.8.16": "ac2485e89f67e6e7d447fa8bce77112d4baf91d1",
    "v0.9.0": "0bde44afa322fdb07d59c9292f4e3f9f4c90df93",
    "v0.9.1": "bdc9eb59bffa238ae672ac1d5c0d70231b2ee93a",
    "v0.10.0": "3248a3819d77235eac0ae8b4129eb41fa4c7bcd0",
    "v0.11.0": "9418a288bffffffdfc2311857213bd717a6a8795",
    "v0.11.1": "be6b5cabfebe0527c3e0e90dad754f36f8bf49c0",
    "v0.11.2": "80f859ede5e29140f64ac81072a44c770477a06c",
}
here = contract(
    {
        f.relative_to("blackbox").as_posix(): f.read_text(encoding="utf-8-sig")
        for f in Path("blackbox").rglob("*")
        if f.suffix in (".py", ".yaml", ".html", ".js")
    }
)
gitui = {"copy", "destination", "github", "link", "repo", "review", "send", "setup"}
oldcode = """
import sys,json,time
from pathlib import Path
from blackbox.main import Store,save
dbpath=Path("data/events.db")
now=int(time.time())
st=Store(dbpath,512,0,options={"disk_guard":False})
uid="switch.legacy_pump"
snap={"entities":[dict(entity_id=uid,platform="esphome",device_id="node1")],"integrations":[dict(domain="esphome",state="loaded")],"devices":[dict(id="node1",name="legacy")],"states":[dict(entity_id=uid,state="on",attributes={"friendly_name":"NO_PUBLIC_NAME"})],"core":{"components":["esphome"]}}
with st.db as db:
 save(db,now-380,({k:json.dumps(v).encode() for k,v in snap.items()},{},{}))
 db.execute("INSERT INTO incidents VALUES(?,?)",(now-150,now+3600))
 db.execute("INSERT INTO windows VALUES(?,?,?)",(now-150,now-290,now-10))
 for i in range(10):
  k='state_changed' if i in (4,5) else 'heartbeat'
  b=dict(format=4)
  if k=='state_changed':
   b["data"]=dict(entity_id=uid,old_state=dict(state="on" if i==4 else "unavailable"),new_state=dict(state="unavailable" if i==4 else "on"))
  db.execute('INSERT INTO events(received,boot,kind,body) VALUES(?,?,?,?)',(now-295+i*30,'prior',k,json.dumps(b)))
 key=bytes(db.execute('SELECT key FROM meta').fetchone()[0])
st.db.close()
Path('expect.json').write_text(json.dumps([now,key.hex()]))
"""
for v, sha in PINNED.items():
    src = tree(sha)
    old = contract(src)
    for n, (a, b) in enumerate(zip(old, here)):
        missing = a - b - (gitui if n == 5 else set())
        assert not missing, (v, n, missing)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "data").mkdir()
        for name, raw in src.items():
            if not name.endswith(".py"):
                continue
            assert re.fullmatch(r"[a-z0-9_]+[.]py", name)
            f = tmp / "blackbox" / name
            f.parent.mkdir(exist_ok=True, parents=True)
            f.write_bytes(raw.encode())
        env = dict(os.environ, PYTHONPATH=str(tmp))
        sp.run([sys.executable, "-B", "-c", oldcode], env=env, cwd=tmp, check=True)
        now, site = json.loads((tmp / "expect.json").read_text())
        oldview = tmp / "data" / "installation-id"
        identity = oldview.read_bytes() if oldview.exists() else None
        st = Store(tmp / "data" / "events.db", 512, 0, options={"disk_guard": False})
        try:
            assert st.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert st.db.execute("SELECT count(*) FROM events").fetchone()[0] == 10
            assert bytes(st.db.execute("SELECT key FROM meta").fetchone()[0]).hex() == site
            assert st.db.execute("SELECT * FROM windows").fetchall() == [(now - 150, now - 290, now - 10)]
            if identity:
                assert oldview.read_bytes() == identity
            report = build(st, now - 300, now)
            assert report["groups"][0]["events"][0]["until"] == now - 145
            for mode in ("audit", "report", "local"):
                path = tmp / (mode + ".zip")
                result = assemble(path, st, None, None, Job(mode, [now - 300, now], ""))
                with zipfile.ZipFile(path) as z:
                    assert z.testzip() is None
                    if mode == "report":
                        assert all(
                            b"NO_PUBLIC_NAME" not in z.read(n) and b"legacy_pump" not in z.read(n)
                            for n in z.namelist()
                        )
                        assert json.loads(z.read("summary.json"))["coverage"]["events"] == 10
                    else:
                        root = json.loads(z.read("index.json"))
                        assert root["schema"] == 5 and root["events"] == 10
                        if mode == "audit":
                            assert len(root["audit"]) == 5
                            assert b"legacy_pump" in z.read("audit/activity.json")
                assert result["events"] == 10
        finally:
            st.db.close()
        print(v, "OK", len(old[1]), len(old[2]), len(old[3]), len(old[4]), len(old[5]))
