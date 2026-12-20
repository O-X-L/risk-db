import sqlite3
from pathlib import Path

from riskdb.builder.config import PTR_CACHE_DB_FILE, PTR_CACHE_DAYS


class PtrCache:
    """Persistent PTR cache backed by SQLite.

    The previous JSON cache had to be rewritten in full on every save, which
    made periodic flushing expensive and meant a crash lost the whole run.
    SQLite allows cheap incremental upserts so we can flush every few minutes
    without losing progress.
    """

    def __init__(self, path: str = PTR_CACHE_DB_FILE):
        self.path = path
        self._cache_sec = PTR_CACHE_DAYS * 24 * 60 * 60

        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.execute('PRAGMA synchronous=NORMAL')
        self.conn.execute('PRAGMA temp_store=MEMORY')
        self.conn.execute(
            'CREATE TABLE IF NOT EXISTS ptr_cache ('
            '  ip  TEXT PRIMARY KEY,'
            '  ptr TEXT NOT NULL,'
            '  ts  INTEGER NOT NULL'
            ')'
        )
        self.conn.commit()

    def load(self, now_ts: int) -> dict:
        # purge expired entries so the cache file does not grow without bound
        self.conn.execute('DELETE FROM ptr_cache WHERE ts + ? <= ?', (self._cache_sec, now_ts))
        self.conn.commit()

        rows = self.conn.execute(
            'SELECT ip, ptr FROM ptr_cache WHERE ts + ? > ?', (self._cache_sec, now_ts),
        ).fetchall()
        return dict(rows)

    def save(self, entries: dict, now_ts: int):
        if not entries:
            return

        self.conn.executemany(
            'INSERT INTO ptr_cache(ip, ptr, ts) VALUES (?,?,?) '
            'ON CONFLICT(ip) DO UPDATE SET ptr = excluded.ptr, ts = excluded.ts',
            [(ip, ptr, now_ts) for ip, ptr in entries.items()],
        )
        self.conn.commit()

    def close(self):
        self.conn.commit()
        self.conn.close()
