"""Independent, size-limited ZIPs taken from one SQLite read transaction."""
import hashlib
import json
import math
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
        self.number, self.offset = number, offset
        self.done = 0

    @property
    def done(self):
        return self.count

    @done.setter
    def done(self, value):
        self.count = value
        self.parent.done = self.offset + value

    @property
    def phase(self):
        return self.parent.phase

    @phase.setter
    def phase(self, value):
        label = "Проверка размера" if self.number == 0 else f"ZIP {self.number}"
        self.parent.phase = f'{label} · {value}'


def split(path, store, job, db, start, end, mark, write):
    limit = job.limit * 1_000_000
    job.interval = [start, end]
    job.total = db.execute('SELECT count(*) FROM events INDEXED BY bytime WHERE received BETWEEN ? AND ?', (start,end)).fetchone()[0]
    if not job.total:
        raise ValueError('Период не содержит записей')
    parts = []
    offset = 0
    prefix = 'bb4-' + job.ident
    pending = [(start, end)]
    while pending:
        job.check()
        a, b = pending.pop()
        num = len(parts) + 1
        volume = dict(set_id=job.ident, number=num, requested_start=start, requested_end=end,
                      limit_bytes=limit, last=b == end)
        root = a==start and b==end
        progress = Progress(job, 0 if root else num, offset)
        meta = write(path, store, progress, db, a, b, mark, volume)
        if root:
            summary = {k:meta[k] for k in ("loss","interruptions","missing_start","missing_end","legacy_events")}
        size = path.stat().st_size
        if size > limit:
            path.unlink()
            if b-a < 0.00001 or len(parts)+len(pending)>4096:
                raise ValueError('Период или контекст слишком велик. Увеличьте лимит ZIP.')
            count = min(128, max(2, math.ceil(size/(limit*0.94))))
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
        parts.append(item)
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
    return dict(events=offset, **summary)
