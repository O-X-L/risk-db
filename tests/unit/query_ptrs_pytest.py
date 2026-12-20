# pylint: disable=protected-access
import riskdb.builder.enrich_data as enrich


class _FakeRR:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class _FakePool:
    def __init__(self, _nameservers=None, _rate_per_server=None):
        self.queried = []

    def resolve_address(self, ip):
        self.queried.append(ip)
        return [_FakeRR('ptr.example.com')]


class _FakeCache:
    def __init__(self, initial=None):
        self.data = dict(initial or {})
        self.saved = []

    def load(self, _now_ts):
        return dict(self.data)

    def save(self, entries, now_ts):
        self.saved.append((dict(entries), now_ts))
        self.data.update(entries)

    def close(self):
        pass


class _FakeStore:
    def __init__(self, ips):
        self._ips = ips
        self.batches = []

    def iter_ips(self):
        for ip in self._ips:
            yield ip, 0

    def set_ptr_batch(self, rows):
        self.batches.extend(rows)


def _lookup_lists():
    return {
        'tor': [], 'vpns': [], 'asn': {},
        'hosting': [], 'vpn': [], 'proxy': [], 'scanner': [],
        'crawler': [], 'isp': [], 'education': [],
    }


def _patch(monkeypatch, ips, initial=None):
    pool = _FakePool()
    cache = _FakeCache(initial)
    store = _FakeStore(ips)
    logs = []

    monkeypatch.setattr(enrich, 'ResolverPool', lambda **kwargs: pool)
    monkeypatch.setattr(enrich, 'PtrCache', lambda: cache)
    monkeypatch.setattr(enrich, 'load_ptr_nameservers', lambda: ['1.1.1.1'])
    monkeypatch.setattr(enrich, 'PTR_LOOKUP_THREADS', 2)
    monkeypatch.setattr(enrich, 'log', logs.append)

    return pool, cache, store, logs


def test_query_ptrs_resolves_and_flushes_cache(monkeypatch):
    ips = ['1.2.3.4', '5.6.7.8', '9.10.11.12']
    pool, cache, store, _ = _patch(monkeypatch, ips)

    enrich.query_ptrs(store=store, lookup_lists=_lookup_lists())

    assert sorted(pool.queried) == sorted(ips)

    stored = {ip: ptr for ip, ptr, _ in store.batches}
    assert stored == {ip: 'ptr.example.com' for ip in ips}

    saved = {}
    for entries, _ in cache.saved:
        saved.update(entries)
    assert set(saved) == set(ips)


def test_query_ptrs_uses_cached_without_query(monkeypatch):
    ips = ['1.2.3.4', '5.6.7.8']
    pool, _, store, _ = _patch(monkeypatch, ips, initial={'1.2.3.4': 'cached.example.com'})

    enrich.query_ptrs(store=store, lookup_lists=_lookup_lists())

    assert pool.queried == ['5.6.7.8']

    stored = {ip: ptr for ip, ptr, _ in store.batches}
    assert stored['1.2.3.4'] == 'cached.example.com'
    assert stored['5.6.7.8'] == 'ptr.example.com'


def test_query_ptrs_logs_progress_with_rpq(monkeypatch):
    ips = ['1.2.3.4', '5.6.7.8']
    _, cache, store, logs = _patch(monkeypatch, ips)
    monkeypatch.setattr(enrich, 'PTR_STATUS_INTERVAL_SEC', 0)
    monkeypatch.setattr(enrich, 'PTR_CACHE_FLUSH_SEC', 0)

    enrich.query_ptrs(store=store, lookup_lists=_lookup_lists())

    status = [m for m in logs if m.startswith('Querying..')]
    flush = [m for m in logs if m.startswith('Flushed PTR-cache')]

    assert status, 'expected at least one Querying.. progress line'
    assert 'rpq' in status[0]
    assert 'ips' in status[0]
    assert 'ptrs' in status[0]

    assert flush, 'expected at least one cache flush'

    saved = {}
    for entries, _ in cache.saved:
        saved.update(entries)
    assert set(saved) == set(ips)
