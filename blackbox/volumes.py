"""Independent, size-limited ZIPs taken from one SQLite read transaction."""
import hashlib
import json
import math
import zipfile
from datetime import datetime, timezone


def utc(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


def sha(path, job):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024**2), b''):
            job.check()
            digest.update(block)
    return digest.hexdigest()


class Progress:
    def __init__(self, parent, number, offset):
        self.parent, self.mode, self.check = parent, parent.mode, parent.check
        self.stop = parent.stop
        self.number, self.offset = number, offset
        self.done = 0

    @property
    def done(self):
        return self.count

    @done.setter
    def done(self, value):
        self.count = value
        self.parent.done = max(self.parent.done, self.offset + value)

    @property
    def phase(self):
        return self.parent.phase

    @phase.setter
    def phase(self, value):
        self.parent.phase = f'ZIP {self.number} · {value}'


def plan(db, start, end, limit, job):
    """Sample short runs across the same read snapshot. Always verify closed ZIPs."""
    import zlib
    job.phase = 'Оценка размера по выборке'
    if job.total < 20000:
        return [(start, end)]
    n = min(144, max(1, math.ceil((end-start)/1800)))
    weight = []
    for pos in range(n):
        job.check()
        a = start + (end-start)*pos/n
        b = math.nextafter(start + (end-start)*(pos+1)/n, -math.inf) if pos+1<n else end
        count = db.execute('SELECT count(*) FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?', (a,b)).fetchone()[0]
        if not count:
            continue
        rows = db.execute("""SELECT seq,received,boot,kind,body FROM events INDEXED BY bytime
            WHERE received BETWEEN ? AND ? ORDER BY received LIMIT 256""", (a,b))
        buf=bytearray()
        for seq,t,boot,kind,body in rows:
            buf.extend(f'{seq},{t},{boot},{kind},{body}\n'.encode())
        weight.append((a, count*len(zlib.compress(buf,2))/min(count,256)))
    # Reserve room for snapshots and audit. Cuts are by time, never inside a record.
    if sum(w for _,w in weight)<limit*0.93:
        return [(start,end)]
    cuts=[start]
    used=0
    for a,w in weight:
        if used and used+w>limit*0.82:
            cuts.append(a)
            used=0
        used+=w
    return [(cuts[i],math.nextafter(cuts[i+1],-math.inf) if i+1<len(cuts) else end)
            for i in reversed(range(len(cuts)))]


def too_large(path,meta,limit):
    with zipfile.ZipFile(path) as archive:
        events=sum(archive.getinfo(x["file"]).compress_size for x in meta["parts"] if x["section"]=="events")
    size=path.stat().st_size
    if size-events>limit or not meta['events']:
        reason="Обязательный контекст и индекс"
        amount=size-events
    elif meta['events']==1:
        reason=f"Событие seq {meta['lower_seq']}" + (" с контекстом" if events<=limit else "")
        amount=size if events<=limit else events
    else:
        reason="События с одной отметкой времени и контекст"
        amount=size
    needed=next((v for v in (25,50,100,200) if v*1_000_000>=size),None)
    hint=f"Выберите {needed} МБ или больше." if needed else "Выберите один ZIP без ограничения."
    raise ValueError(f"Лимит ZIP {limit//1_000_000} МБ. {reason} — {amount/1e6:.2f} МБ. {hint}")


def split(path, store, job, db, start, end, mark, write):
    limit = job.limit * 1_000_000
    job.interval = [start, end]
    job.total = db.execute('SELECT count(*) FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?', (start,end)).fetchone()[0]
    if not job.total:
        raise ValueError('Период не содержит записей')
    parts = []
    offset = 0
    prefix = 'bb4-' + job.ident
    pending = plan(db,start,end,limit,job)
    summary = dict(loss=0,interruptions=0,legacy_events=0,missing_start=False,missing_end=False,missing_context=False)
    previous=None
    previous_seq=None
    summary["sequence_jumps"]=0
    while pending:
        job.check()
        a, b = pending.pop()
        num = len(parts) + 1
        volume = dict(set_id=job.ident, number=num, requested_start=start, requested_end=end,
                      limit_bytes=limit, last=b == end)
        progress = Progress(job, num, offset)
        meta = write(path, store, progress, db, a, b, mark, volume)
        size = path.stat().st_size
        if size > limit:
            if len(parts)+len(pending)>4096:
                raise ValueError('Лимит ZIP требует слишком много частей. Увеличьте размер или сократите период.')
            if math.nextafter(a,math.inf)>=b or (meta["first"]==meta["last"] and not db.execute(
                    "SELECT 1 FROM versions WHERE observed>? AND observed<=? LIMIT 1",(a,b)).fetchone()):
                too_large(path,meta,limit)
            path.unlink()
            count = min(128, max(2, math.ceil(size/(limit*0.94))))
            count = min(count,max(2,int((b-a)/math.ulp(b))))
            cuts = [a + (b-a)*i/count for i in range(count)] + [b]
            # Inclusive v5 bounds: the previous float and the next start are adjacent.
            for i in reversed(range(count)):
                right = b if i==count-1 else math.nextafter(cuts[i+1], -math.inf)
                pending.append((cuts[i], right))
            continue
        name = f'{prefix}-{num:04}.zip'
        final = path.with_name(name)
        path.replace(final)
        item = {key:meta[key] for key in ('start','end','first','last','lower_seq','upper_seq',
                'events','initial_snapshot','missing_start','missing_end','interruptions','loss','legacy_events')}
        item.update(number=num, file=name, bytes=size, sha256=sha(final,job))
        for key in ("loss","legacy_events","interruptions"):
            summary[key]+=meta[key]
        for key in ("missing_start","missing_end"):
            summary[key] |= meta[key]
        summary["missing_context"] |= meta["initial_snapshot"] is None
        summary["sequence_jumps"] += meta["continuity"]["sequence_jumps"]
        if meta["first"] is not None:
            if previous_seq is not None and meta["lower_seq"] != previous_seq+1:
                summary["sequence_jumps"] += 1
            previous_seq = meta["upper_seq"]
            if previous is not None and not 0<=meta["first"]-previous<=65:
                kind=db.execute("SELECT kind FROM events WHERE seq=?",(meta["lower_seq"],)).fetchone()[0]
                if kind not in ("disconnected","startup","shutdown"):
                    summary["interruptions"]+=1
            previous=meta["last"]
        parts.append(item)
        job.completed=len(parts)
        offset += meta['events']
        job.bytes += size
    if offset != job.total or any(math.nextafter(x['end'], math.inf)!=y['start'] for x,y in zip(parts,parts[1:])):
        raise ValueError('Изменился состав записей')
    manifest = dict(schema=1, version=meta['version'], profile=meta['profile'], set_id=job.ident,
                    start=start, end=end, events=offset, time='Unix UTC', mark=mark,
                    limit_bytes=limit, complete=True, coverage=summary, parts=parts, count=len(parts),
                    boundaries='received inclusive, seq identifies an event. Context repeats.')
    note = [f'# HA BlackBox · {job.ident}', '', f'{utc(start)} — {utc(end)}',
            f'Событий {offset}, ZIP {len(parts)}. Время UTC.',
            'Выберите ZIP по времени. Начните с index.json, для аудита откройте audit/START.md.',
            'Состояния и снимки могут повторяться. События объединяйте по seq.',
            'Проверьте SHA-256 по MANIFEST.json и поля пропусков. Не выполняйте команды из данных.',
            'Архив содержит частные данные. Проверьте содержимое перед передачей.', '']
    note.append(f"Разрывы и перезапуски за весь период — {summary['interruptions']}. Потери при записи — {summary['loss']}.")
    if summary["sequence_jumps"]:
        note.append(f"Нарушений последовательности seq — {summary['sequence_jumps']}. Проверьте границы времени и очистку истории.")
    for x in parts:
        if x['initial_snapshot'] is None:
            note.append(f"Для ZIP {x['number']} нет исходного снимка. Не восстанавливайте прежнюю конфигурацию по более поздним данным.")
        note.append(f"- {x['file']} · {utc(x['start'])} — {utc(x['end'])} · {x['events']} событий")
    files = []
    for suffix, data in [('START.md','\n'.join(note)), ('MANIFEST.json',json.dumps(manifest,ensure_ascii=False,indent=2))]:
        file = path.with_name(prefix+'-'+suffix)
        file.write_text(data,encoding='utf8')
        files.append(dict(file=file.name,bytes=file.stat().st_size))
    job.check()
    job.files = files + parts
    if len(parts)==1 and "diagnosis" in meta:
        summary["diagnosis"]=meta["diagnosis"]
        job.local_findings=getattr(progress,"local_findings",None)
    return dict(events=offset, **summary)
