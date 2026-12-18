"""Sealed enrollment. Private key and encrypted credential never leave /data."""
import base64
import json
import os
import re
import tempfile
import time
from pathlib import Path
from nacl.public import PrivateKey, SealedBox


def atomic(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)


class Vault:
    def __init__(self, base):
        root=Path(base)/"private"
        root.mkdir(mode=0o700,exist_ok=True)
        if root.is_symlink():
            raise ValueError()
        if os.name!="nt":
            root.chmod(0o700)
        key=root/"key"
        self.path=root/"github"
        if not key.exists():
            if self.path.exists():
                raise ValueError()
            atomic(key,bytes(PrivateKey.generate()))
        self.boxkey=PrivateKey(key.read_bytes())
        self.public=bytes(self.boxkey.public_key).hex()

    def state(self):
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_bytes())

    def decrypt(self,code,repo):
        if not isinstance(code,str) or not code.startswith("BB2.") or len(code)>1500:
            raise ValueError()
        sealed=base64.b64decode(code[4:],altchars=b"-_",validate=True)
        data=json.loads(SealedBox(self.boxkey).decrypt(sealed))
        if (data["repo"]!=repo or not re.fullmatch(r"github_pat_[A-Za-z0-9_]{20,244}",data["pat"])
                or type(data["issued"]) is not int):
            raise ValueError()
        return data

    def enroll(self,code,repo):
        data=self.decrypt(code,repo)
        if not -60<=time.time()-data["issued"]<=600 or data["issued"]<=self.state().get("issued",0):
            raise ValueError()
        return data

    def save(self,code,repo,repo_id):
        data=self.enroll(code,repo)
        atomic(self.path,json.dumps(dict(code=code,issued=data["issued"],repo=repo,repo_id=repo_id)).encode())

    def load(self,repo):
        state=self.state()
        if not repo or state.get("repo")!=repo or not state.get("repo_id"):
            return None
        return self.decrypt(state["code"],repo)["pat"],state["repo_id"]

    def forget(self):
        atomic(self.path,json.dumps(dict(issued=max(int(time.time()),self.state().get("issued",0)))).encode())
