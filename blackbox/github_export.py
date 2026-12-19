"""Manual, one-shot GitHub publication of a locally generated diagnostic ZIP."""
import asyncio
import base64
import hashlib
import html
import io
from pathlib import Path
import json
import re
import secrets
import time
import zipfile

from aiohttp import ClientSession, ClientTimeout, TCPConnector, web

if __package__:
    from .vault import Vault
else:
    from vault import Vault

def target(options):
    repo = options.get("github_repository", "")
    if (options.get("github_enabled") is True and isinstance(repo,str)
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}", repo)
            and repo.split("/")[1] not in {".",".."}):
        return repo
    return ""


def github(token):
    headers={"Authorization":"Bearer "+token, "Accept":"application/vnd.github+json"}
    return ClientSession(connector=TCPConnector(force_close=True),headers=headers,timeout=ClientTimeout(total=50),trust_env=False)


async def private_meta(session,repo):
    async with session.get("https://api.github.com/repos/"+repo,allow_redirects=False) as response:
        if response.status!=200:
            return None
        meta=await response.json()
        if (meta.get("private") is not True or meta.get("visibility")!="private"
                or meta.get("full_name","").lower()!=repo.lower() or meta.get("archived")
                or meta.get("disabled") or meta.get("fork") or not meta.get("default_branch")
                or type(meta.get("id")) is not int):
            return None
        return meta


async def validate(repo,token):
    async with github(token) as session:
        meta=await private_meta(session,repo)
        if not meta or meta.get("permissions",{}).get("push") is False:
            return None
        async with session.get("https://api.github.com/repos/"+repo+"/git/ref/heads/"+meta["default_branch"],allow_redirects=False) as branch:
            if branch.status!=200:return None
        return meta["id"]


def page(text, status=200):
    return web.Response(text="""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
    <title>BlackBox · GitHub</title><style>body{background:#10232b;color:#edf6f5;font:17px/1.5 system-ui;
    margin:4% auto;padding:18px;max-width:660px;overflow-wrap:anywhere}h2,a{color:#8fe0cc}
    button,input{padding:10px;border-radius:8px;font-size:16px;margin:6px 0}button{background:#8fe0cc;cursor:pointer}
    small{color:#bad0d4}</style><a href="./">← К панели</a><h2>BlackBox · GitHub</h2>"""+text,
    status=status,content_type="text/html",headers={"Cache-Control":"no-store","Referrer-Policy":"no-referrer",
    "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"})


class Export:
    def __init__(self,options,peer,csrf,base):
        self.pinned=target(options)
        self.enabled=options.get("github_enabled") is True
        self.repo=self.pinned
        self.locked=lambda:False
        self.peer=peer
        self.csrf=csrf
        self.pending=None
        self.timer=None
        self.busy=False
        self.vault=None
        try:
            self.vault=Vault(base)
            if self.enabled and not self.repo and not options.get("github_repository"):
                self.repo=target(dict(github_enabled=True,github_repository=self.vault.state().get("repo","")))
        except Exception:
            pass

    def saved(self):
        try:
            return self.vault.load(self.repo)
        except Exception:
            return None

    def status_html(self):
        if not self.vault:
            return "<p>Хранилище ключей недоступно. Запись событий продолжается.</p>"
        if not self.repo and not self.vault.path.exists():
            return ""
        label="Токен сохранён" if self.saved() else "Нет токена для этого репозитория"
        return f'<p>{label}<br><a style="color:#8fe0cc" href="./credential">Настроить GitHub →</a></p>'

    async def settings(self,request):
        if request.remote!=self.peer or not self.vault:
            raise web.HTTPForbidden()
        form=f'<form method="post" action="./credential" autocomplete="off"><input type=hidden name=token value="{self.csrf}">'
        nonce=secrets.token_urlsafe(24)
        text="<p>Включите отправку в GitHub в настройках приложения. Локальный ZIP работает независимо.</p>"
        if self.enabled:
            key=self.vault.public
            lib=Path(__file__).with_name("offline.html").read_text(encoding="utf8")
            crypto=lib.split("<script>",1)[1].split("</script>",1)[0]
            seal="async function make"+lib.split("async function make",1)[1].split("sodium.ready.then",1)[0]
            fixed="readonly" if self.pinned else ""
            text=f"""<h3>Подключение без отдельной программы</h3>
<p>1. Создайте отдельный <a href="https://github.com/new" rel="noreferrer" target="_blank">приватный репозиторий</a> с README. Выберите его единственным в правах токена.</p>
<p>2. <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noreferrer">Создайте Fine-grained token</a>. Разрешите Contents → Read and write. Не давайте доступ ко всем репозиториям. Установите срок действия.</p>
<p>3. Проверьте владельца и имя. Вставьте токен только в защищённом окне. Он шифруется в этом браузере для данной установки. Для проверки приложение связывается с GitHub.</p>
{form}<label>Репозиторий<br><input name="repo" id="repo" value="{html.escape(self.repo)}" placeholder="owner/repo" maxlength="140" {fixed} required></label>
<div id="secure" hidden><label>Персональный токен<br><input type="password" id="secret" autocomplete="new-password" maxlength="255" placeholder="github_pat_…" spellcheck="false"></label>
<button type="button" id="seal">Зашифровать и подключить</button></div>
<p id="info" role="status">Для прямого ввода откройте HA через HTTPS. Для HTTP используйте автономный режим ниже.</p>
<details id="manual"><summary>Автономный режим · BB2</summary>
<p>Откройте <a href="./offline" download>локальный файл шифрования</a> и сверьте ключ сервера по доверенному каналу.</p>
<code>{key}</code><br><label>Код BB2<br><input type="password" name="sealed" id="sealed" autocomplete="new-password" maxlength="1500"></label>
<button type="submit" id="submit">Проверить и сохранить BB2</button></details>
<input type="hidden" name="action" value="save"></form>
<p>После подключения выключите settings_unlocked. Отправка архива требует отдельного подтверждения.</p>
<script nonce="{nonce}">{crypto}</script><script nonce="{nonce}">{seal}
const el=id=>document.getElementById(id);
if(window.isSecureContext && location.protocol==='https:') sodium.ready.then(()=>{{
 el('secure').hidden=false;el('info').textContent='В приложение передаётся только код BB2.';
 el('seal').onclick=async()=>{{
  if(!el('repo').reportValidity())return;
  el('seal').disabled=true;
  try{{
   el('sealed').value=await make(el('repo').value.trim(),'{key}',el('secret').value.trim());
   el('secret').value='';el('info').textContent='Проверяем доступ…';
   el('submit').form.requestSubmit();
  }}catch{{el('info').textContent='Проверьте имя и формат токена.';el('seal').disabled=false}}
  finally{{el('secret').value=''}}
 }};
 el('secret').onkeydown=e=>{{if(e.key==='Enter'){{e.preventDefault();el('seal').click()}}}};
}});
</script>"""
        try:
            existing=self.vault.state().get("repo")
        except Exception:
            return page("Ошибка чтения хранилища.",503)
        if existing:
            text+=f"""<hr><p>Сохранён токен для {html.escape(existing)}. Новый код заменит его.
            Удаление из BlackBox не отзывает токен на GitHub.</p>{form}
            <label><input required type=checkbox name=confirm value=yes> Удалить сохранённый токен</label>
            <button name=action value=forget>Удалить из BlackBox</button></form>"""
        response=page(text)
        response.headers["Content-Security-Policy"]=f"default-src 'none'; script-src 'nonce-{nonce}' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"
        return response

    async def manage(self,request):
        if (not self.vault or request.remote!=self.peer or request.content_type!="application/x-www-form-urlencoded"
                or not request.content_length or request.content_length>4096):
            raise web.HTTPForbidden()
        form=await request.post()
        if form.get("token")!=self.csrf or "pat" in form:
            raise web.HTTPForbidden()
        if self.busy or self.locked():
            return page("Другая операция ещё выполняется.",409)
        self.busy=True
        try:
            if form.get("action")=="forget" and form.get("confirm")=="yes":
                self.vault.forget()
                self.repo=self.pinned
                self.clear()
                return page('Токен удалён из приложения. <a href="https://github.com/settings/personal-access-tokens" rel="noreferrer" target="_blank">Отозвать токен в GitHub</a>')
            repo=target(dict(github_enabled=self.enabled,github_repository=form.get("repo",self.repo).strip()))
            if form.get("action")!="save" or not repo or self.pinned and repo!=self.pinned:
                return page("Привязка отключена.",403)
            code=form.get("sealed","").strip()
            data=self.vault.enroll(code,repo)
            repo_id=await validate(repo,data["pat"])
            if not repo_id:
                return page("Проверьте срок действия, доступ к выбранному репозиторию и его приватность.",403)
            self.vault.save(code,repo,repo_id)
            self.repo=repo
            self.clear()
            return page("Токен сохранён. Архив не отправлялся. Закройте настройки, выключив settings_unlocked.")
        except Exception:
            return page("Не удалось привязать ключ. Создайте свежий код BB2 и проверьте доступ к GitHub.",400)
        finally:
            self.busy=False

    def clear(self):
        if self.timer:
            self.timer.cancel()
        self.pending=None


class PublishError(Exception):
    pass

async def send(export,archive,job):
    from urllib.parse import quote
    if job.mode!="github" or not job.approved or archive!=job.package or job.repo!=export.repo:
        raise PublishError("Подтверждение пакета отсутствует")
    with zipfile.ZipFile(archive) as check:
        manifest=check.read("index.json")
        if hashlib.sha256(manifest).hexdigest()!=job.digest or json.loads(manifest).get("profile")!="github-filtered":
            raise PublishError("Отправка этого профиля запрещена")
    saved=export.saved()
    if not saved:
        raise PublishError("Настройте приватный репозиторий и привяжите токен")
    token,rid=saved
    repo=export.repo
    prefix="blackbox/"+time.strftime("%Y%m%d-%H%M%S",time.gmtime())+"-"+secrets.token_hex(4)
    url="https://api.github.com/repos/"+repo
    async with github(token) as session:
        async def verify():
            meta=await private_meta(session,repo)
            if not meta or meta["id"]!=rid:
                raise PublishError("Нет доступа к привязанному приватному репозиторию")
            return meta["default_branch"]
        branch=quote(await verify(),safe="/")
        async def api(method,endpoint,data=None):
            job.check()
            async with session.request(method,url+endpoint,json=data,allow_redirects=False) as r:
                if r.status not in (200,201):
                    raise PublishError(f"GitHub HTTP {r.status} · "+{403:"права или лимит API",422:"конфликт версии или размера",429:"лимит запросов"}.get(r.status,"запрос отклонён"))
                return await r.json()
        async def tree(items,base=None):
            obj=dict(tree=items)
            if base:
                obj["base_tree"]=base
            return (await api("POST","/git/trees",obj))["sha"]
        def file(name,body):
            return dict(path=name,type="blob",mode="100644",content=body)
        async def blobs(items):
            result=await api("POST","/git/trees",dict(tree=items))
            seen={i["path"]:i["sha"] for i in result["tree"]}
            for item in items:
                b=item["content"].encode()
                if seen.get(item["path"])!=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest():
                    raise PublishError("GitHub вернул другую контрольную сумму")
            return result["sha"]
        with zipfile.ZipFile(archive) as z:
            index=json.loads(manifest)
            items=index["parts"]
            job.phase="Отправка частей"
            job.done=0
            job.total=len(items)
            root=[]
            for pos in range(0,len(items),6):
                dirname=f"data-{pos//6:05}"
                group=[]
                for part in items[pos:pos+6]:
                    name=part["file"]
                    value=await asyncio.to_thread(z.read,name)
                    if hashlib.sha256(value).hexdigest()!=part["sha256"]:
                        raise PublishError("Повреждение локальной части")
                    group.append(file(name,value.decode()))
                    part["file"]=dirname+"/"+name
                sha=await blobs(group)
                root.append(dict(path=dirname,mode="040000",type="tree",sha=sha))
                job.done+=len(group)
                await asyncio.sleep(0.9)
            job.phase="Запись индекса"
            index["recipient"]=repo
            root.append(file("index.json",json.dumps(index,ensure_ascii=False,indent=1)))
            package=await tree(root)
        if quote(await verify(),safe="/")!=branch:
            raise PublishError("Изменилась ветка назначения")
        head=await api("GET","/git/ref/heads/"+branch)
        parent=head["object"]["sha"]
        base=(await api("GET","/git/commits/"+parent))["tree"]["sha"]
        final=await tree([dict(path=prefix,mode="040000",type="tree",sha=package)],base)
        commit=await api("POST","/git/commits",dict(message="BlackBox 0.8.10 "+prefix+" [skip ci]",tree=final,parents=[parent]))
        job.check()
        job.committing=True
        job.phase="Публикация"
        await api("PATCH","/git/refs/heads/"+branch,dict(sha=commit["sha"],force=False))
        return f"https://github.com/{repo}/blob/{commit['sha']}/{prefix}/index.json"
