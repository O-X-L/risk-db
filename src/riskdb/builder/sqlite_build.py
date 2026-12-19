# pylint: disable=R0914,R0915

import json
import sqlite3
from ipaddress import ip_network
from pathlib import Path
from time import time

from riskdb.config import NET_SIZE
from riskdb.builder.util import log
from riskdb.builder.obj.report import Report


def ip_version(ip: str) -> int:
    return 6 if ':' in ip else 4


def net_of(ip: str) -> str:
    return str(ip_network(f'{ip}/{NET_SIZE[ip_version(ip)]}', strict=False))


def is_maybe_hacked(comment: str, user_agent: str) -> bool:
    c = comment.lower() + user_agent.lower()
    return c.find('wordpress') != -1 and c.find('https') != -1


SCHEMA = '''
CREATE TABLE IF NOT EXISTS ips (
    ip           TEXT PRIMARY KEY,
    asn          INTEGER NOT NULL DEFAULT 0,
    net          TEXT NOT NULL DEFAULT '',
    ptr          TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL DEFAULT '[]',
    is_dynamic   INTEGER NOT NULL DEFAULT 0,
    maybe_hacked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ips_net ON ips(net);
CREATE INDEX IF NOT EXISTS idx_ips_asn ON ips(asn);

CREATE TABLE IF NOT EXISTS nets (
    net TEXT PRIMARY KEY,
    asn INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS reports (
    ip         TEXT NOT NULL,
    cat        TEXT NOT NULL,
    legitimacy INTEGER NOT NULL,
    cnt        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, cat, legitimacy)
) WITHOUT ROWID;
'''


class AggregateStore:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.execute('PRAGMA journal_mode=WAL')
        self.conn.execute('PRAGMA synchronous=NORMAL')
        self.conn.execute('PRAGMA temp_store=MEMORY')
        self.conn.executescript(SCHEMA)
        self._read_conn = None
        self._maybe_hacked = set()

    def close(self):
        self.conn.commit()
        self.conn.close()
        if self._read_conn is not None:
            self._read_conn.close()

    # --- ingestion (catalog + aggregation in a single pass) ---

    def ingest(self, loader, reporters, asn_db_ip4, asn_db_ip6, batch_size: int = 100_000, log_interval: int = 30):
        ip_batch = {}
        report_batch = {}
        i = 0
        last_log = time()
        for raw in loader:
            try:
                r = Report(raw=raw, reporters=reporters)

            except KeyError:
                continue

            i += 1
            ip_batch[r.ip] = None
            key = (r.ip, r.category, r.legitimacy)
            report_batch[key] = report_batch.get(key, 0) + 1

            if is_maybe_hacked(r.comment, r.user_agent):
                self._maybe_hacked.add(r.ip)

            if len(ip_batch) >= batch_size or len(report_batch) >= batch_size:
                self._flush_catalog(ip_batch, asn_db_ip4, asn_db_ip6)
                ip_batch = {}
                self._flush_reports(report_batch)
                report_batch = {}

            if time() - last_log >= log_interval:
                ips = self.conn.execute('SELECT COUNT(*) FROM ips').fetchone()[0] + len(ip_batch)
                log(f'Loading reports.. {i:_} reports | {ips:_} IPs')
                last_log = time()

        self._flush_catalog(ip_batch, asn_db_ip4, asn_db_ip6)
        self._flush_reports(report_batch)
        self._flush_maybe_hacked()

    def _flush_catalog(self, batch: dict, asn_db_ip4, asn_db_ip6):
        ip_rows = []
        net_rows = []
        for ip in batch.keys():
            if ip_version(ip) == 4:
                asn = asn_db_ip4.get(ip)

            else:
                asn = asn_db_ip6.get(ip)

            try:
                asn = int(asn['asn'])

            except (TypeError, ValueError, KeyError):
                asn = 0

            net = net_of(ip)
            ip_rows.append((ip, asn, net))
            net_rows.append((net, asn))

        self.conn.executemany('INSERT OR IGNORE INTO ips(ip, asn, net) VALUES (?,?,?)', ip_rows)
        self.conn.executemany('INSERT OR IGNORE INTO nets(net, asn) VALUES (?,?)', net_rows)
        self.conn.commit()

    def _flush_reports(self, batch: dict):
        self.conn.executemany(
            'INSERT INTO reports(ip, cat, legitimacy, cnt) VALUES (?,?,?,?) '
            'ON CONFLICT(ip, cat, legitimacy) DO UPDATE SET cnt = cnt + excluded.cnt',
            [(k[0], k[1], k[2], v) for k, v in batch.items()],
        )
        self.conn.commit()

    def _flush_maybe_hacked(self):
        if len(self._maybe_hacked) == 0:
            return

        self.conn.executemany(
            'UPDATE ips SET maybe_hacked = 1 WHERE ip = ? AND maybe_hacked = 0',
            [(ip,) for ip in self._maybe_hacked],
        )
        self._maybe_hacked.clear()
        self.conn.commit()

    # --- PTR pass ---

    def iter_ips(self):
        # use a separate connection so concurrent ptr/kind writes do not disturb this cursor
        if self._read_conn is None:
            self._read_conn = sqlite3.connect(self.path)

        cur = self._read_conn.execute('SELECT ip, asn FROM ips')
        for row in cur:
            yield row[0], row[1]

        cur.close()

    def set_ptr_batch(self, rows):
        self.conn.executemany(
            'UPDATE ips SET ptr = ?, kind = ?, is_dynamic = ? WHERE ip = ?',
            [(ptr, json.dumps(kind), 1 if 'dynamic' in kind else 0, ip) for ip, ptr, kind in rows],
        )
        self.conn.commit()

    # --- dump ---

    def totals_by(self, column: str, min_reports: int) -> list:
        self._check_column(column)
        sql = (
            f'SELECT i.{column}, SUM(r.cnt) FROM reports r '
            f'JOIN ips i ON i.ip = r.ip GROUP BY i.{column} '
            f'HAVING SUM(r.cnt) >= ?'
        )
        return self.conn.execute(sql, (min_reports,)).fetchall()

    def category_counts_by(self, column: str, threshold: int, min_reports: int) -> dict:
        self._check_column(column)
        sql = (
            f'SELECT i.{column}, r.cat, SUM(r.cnt) FROM reports r '
            f'JOIN ips i ON i.ip = r.ip WHERE r.legitimacy >= ? AND i.{column} IN ('
            f'    SELECT i2.{column} FROM reports r2 JOIN ips i2 ON i2.ip = r2.ip '
            f'    GROUP BY i2.{column} HAVING SUM(r2.cnt) >= ?'
            f') GROUP BY i.{column}, r.cat'
        )
        out = {}
        for entity, cat, cnt in self.conn.execute(sql, (threshold, min_reports)):
            out.setdefault(entity, {})[cat] = cnt

        return out

    def fetch_ips(self, min_reports: int) -> list:
        sql = (
            'SELECT i.ip, i.ptr, i.kind, i.maybe_hacked, i.asn, t.total FROM ips i '
            'JOIN (SELECT ip, SUM(cnt) AS total FROM reports GROUP BY ip HAVING SUM(cnt) >= ?) t '
            'ON t.ip = i.ip'
        )
        return self.conn.execute(sql, (min_reports,)).fetchall()

    def fetch_nets(self) -> dict:
        sql = 'SELECT n.net, n.asn, COUNT(i.ip) FROM nets n LEFT JOIN ips i ON i.net = n.net GROUP BY n.net'
        return {row[0]: (row[1], row[2]) for row in self.conn.execute(sql)}

    def net_dynamic_fraction(self, net: str) -> float:
        row = self.conn.execute(
            'SELECT SUM(is_dynamic), COUNT(*) FROM ips WHERE net = ?', (net,),
        ).fetchone()
        if row[0] is None or row[1] == 0:
            return 0.0

        return row[0] / row[1]

    @staticmethod
    def _check_column(column: str):
        if column not in ('ip', 'net', 'asn'):
            raise ValueError(f'Invalid column: {column}')
