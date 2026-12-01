from contextlib import closing
"""Generate an explicitly synthetic, local Chromium-style history database."""
import sqlite3
from datetime import datetime
from pathlib import Path
from forensics import EPOCH, BEIJING

DEMO_ROWS = [
 ('2026-12-01 09:00:00','Python 官网','https://www.python.org/',0),
 ('2026-12-01 09:01:00','SQLite 首页','https://www.sqlite.org/',0),
 ('2026-12-01 09:02:00','SQLite 文档','https://www.sqlite.org/docs.html',2),
 ('2026-12-01 09:03:00','SELECT 文档','https://www.sqlite.org/lang_select.html',3),
 ('2026-12-01 09:04:00','数字取证 - 搜索请求','https://www.baidu.com/s?wd=数字取证',0),
 ('2026-12-01 09:04:01','安全验证','https://example.org/verification',5),
 ('2026-12-01 09:05:00','Python sqlite3 文档','https://docs.python.org/3/library/sqlite3.html',1),
 ('2026-12-02 10:00:00','再次访问 SQLite 文档','https://www.sqlite.org/docs.html',0),
]

def create_demo(path):
    path=Path(path)
    # Never replace an existing file: callers choose a fresh temporary path.
    with path.open('xb'):
        pass
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript('''CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
            CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER,from_visit INTEGER);''')
        for i,(stamp,title,url,previous) in enumerate(DEMO_ROWS,1):
            delta=datetime.fromisoformat(stamp).replace(tzinfo=BEIJING)-EPOCH
            raw=(delta.days*86400+delta.seconds)*1_000_000+delta.microseconds
            conn.execute('INSERT INTO urls VALUES(?,?,?)',(i,url,title))
            conn.execute('INSERT INTO visits VALUES(?,?,?,?)',(i,i,raw,previous))
    return path
