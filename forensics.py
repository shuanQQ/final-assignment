"""Read-only Chromium history analysis. Python standard library only."""
from __future__ import annotations

from contextlib import closing
import csv
import hashlib
import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

BEIJING = timezone(timedelta(hours=8))
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
MAX_RECORDS = 100_000


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def convert_time(value) -> str:
    try:
        if not isinstance(value, int) or value <= 0:
            return ''
        return (EPOCH + timedelta(microseconds=value)).astimezone(BEIJING).strftime('%Y-%m-%d %H:%M:%S')
    except (OverflowError, ValueError):
        return ''


def domain(url: str) -> str:
    try:
        return urlsplit(url).hostname or '(无域名)'
    except ValueError:
        return '(无域名)'


@dataclass(frozen=True)
class Visit:
    visit_id: int
    raw_time: int
    time: str
    title: str
    url: str
    domain: str
    from_visit: int


@dataclass(frozen=True)
class Evidence:
    path: Path
    digest: str
    size: int
    total: int
    visits: tuple[Visit, ...]
    loaded_utc: str

    @property
    def truncated(self):
        return self.total > len(self.visits)


def load_history(path: str | Path, limit: int = MAX_RECORDS) -> Evidence:
    path = Path(path).resolve(strict=True)
    if limit < 1:
        raise ValueError('记录上限必须大于 0。')
    if not path.is_file():
        raise ValueError('请选择 History 数据库文件。')
    wal = path.with_name(path.name + '-wal')
    if wal.exists() and wal.stat().st_size:
        raise ValueError('数据库存在活动 WAL，请关闭浏览器后重新复制数据库及相关文件。')
    digest = sha256(path)
    with path.open('rb') as stream:
        if stream.read(16) != b'SQLite format 3\x00':
            raise ValueError('文件不是 SQLite 数据库。')
    try:
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=3)) as conn:
            conn.execute('PRAGMA query_only=ON')
            if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                raise ValueError('数据库完整性检查未通过。')
            for table, required in [('urls', {'id', 'url', 'title'}),
                                    ('visits', {'id', 'url', 'visit_time', 'from_visit'})]:
                columns = {r[1] for r in conn.execute(f'PRAGMA table_info({table})')}
                if not required <= columns:
                    raise ValueError(f'缺少 {table} 表或必要字段，请选择 Chromium History 数据库。')
            total = conn.execute('SELECT COUNT(*) FROM visits v JOIN urls u ON v.url=u.id').fetchone()[0]
            raw = conn.execute('''SELECT v.id, v.visit_time, COALESCE(u.title,''),
                       COALESCE(u.url,''), COALESCE(v.from_visit,0)
                FROM visits v JOIN urls u ON v.url=u.id
                ORDER BY v.visit_time, v.id LIMIT ?''', (limit,)).fetchall()
    except sqlite3.DatabaseError as exc:
        raise ValueError(f'无法读取数据库：{exc}') from exc
    if sha256(path) != digest:
        raise ValueError('读取期间文件发生变化，请保存稳定副本后重新导入。')
    visits = tuple(Visit(r[0], r[1], convert_time(r[1]), r[2], r[3], domain(r[3]), r[4]) for r in raw)
    return Evidence(path, digest, path.stat().st_size, total, visits,
                    datetime.now(timezone.utc).isoformat())


def parse_day(value: str) -> date | None:
    value = value.strip()
    if not value:
        return None
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        raise ValueError('日期请使用 YYYY-MM-DD 格式。')
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError('日期不存在，请检查年月日。') from exc


def filter_visits(visits, keyword='', start='', end='') -> list[Visit]:
    first, last = parse_day(start), parse_day(end)
    if first and last and first > last:
        raise ValueError('开始日期不能晚于结束日期。')
    keyword = keyword.strip().casefold()
    result = []
    for row in visits:
        if keyword and keyword not in (row.title+' '+row.url+' '+row.domain).casefold():
            continue
        if first or last:
            if not row.time:
                continue
            day = date.fromisoformat(row.time[:10])
            if (first and day < first) or (last and day > last):
                continue
        result.append(row)
    return result


def statistics(visits) -> dict:
    visits = list(visits)
    times = [v.time for v in visits if v.time]
    return {'count': len(visits), 'domains': len({v.domain for v in visits}),
            'first': min(times, default=''), 'last': max(times, default=''),
            'invalid_times': sum(not v.time for v in visits),
            'top_domains': Counter(v.domain for v in visits).most_common(5)}


def safe_cell(value):
    """Avoid spreadsheet formula execution; original values remain in memory."""
    value = str(value)
    return "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t','\r','\n')) else value


def export_csv(evidence: Evidence, visits, destination: str | Path, filters=None):
    destination = Path(destination).resolve()
    audit = destination.with_name(destination.name + '.audit.json')
    protected = [evidence.path, *[evidence.path.with_name(evidence.path.name+s) for s in ['-wal','-shm','-journal']]]
    for output in [destination, audit]:
        for original in protected:
            if output == original or (output.exists() and original.exists() and output.samefile(original)):
                raise ValueError('导出位置不能覆盖证据文件或数据库附属文件。')
    if sha256(evidence.path) != evidence.digest:
        raise ValueError('源文件已改变，请重新导入后再导出。')
    rows = list(visits)
    with destination.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['访问编号','北京时间 UTC+8','网页标题','网址','域名','来源访问编号','原始时间戳'])
        for row in rows:
            writer.writerow([row.visit_id,row.time,safe_cell(row.title),safe_cell(row.url),
                             safe_cell(row.domain),row.from_visit,row.raw_time])
    metadata = {'software':'HistoryLens 1.0','source_file':evidence.path.name,
                'source_sha256':evidence.digest,'source_bytes':evidence.size,
                'loaded_utc':evidence.loaded_utc,'exported_utc':datetime.now(timezone.utc).isoformat(),
                'timezone':'UTC+08:00','total_database_visits':evidence.total,
                'loaded_visits':len(evidence.visits),'load_truncated':evidence.truncated,
                'exported_visits':len(rows),'filters':filters or {},
                'csv_sha256':sha256(destination),'formula_protection':True,
                'source_sha256_after':sha256(evidence.path)}
    audit.write_text(json.dumps(metadata,ensure_ascii=False,indent=2),encoding='utf-8')
    return metadata
