from riskdb.builder.sqlite_build import ip_version, net_of, is_maybe_hacked, AggregateStore
from riskdb.builder.obj.reporter import Reporter
from riskdb.users import USERS


class _FakeMMDB:
    def __init__(self, data):
        self._data = data

    def get(self, ip):
        return self._data.get(ip)


def _raw(ip, cat):
    return {'ip': ip, 'cat': cat, 'cmt': '', 'by': '', 'token': '', 'time': 123, 'an': 0}


def test_ingest_handles_null_string_fields(tmp_path):
    # raw reports may contain JSON 'null' for optional string fields
    store = AggregateStore(str(tmp_path / 'agg.sqlite'))
    try:
        reporters = [Reporter(user) for user in USERS]
        asn_db = _FakeMMDB({'1.2.3.4': {'asn': 16509}})
        loader = [{
            'ip': '1.2.3.4', 'cat': 'bot', 'cmt': None, 'by': None,
            'token': '', 'ua': None, 'ja4': None, 'an': 0,
        }]

        store.ingest(loader=loader, reporters=reporters, asn_db_ip4=asn_db, asn_db_ip6=asn_db)

        totals = dict(store.totals_by('ip', min_reports=0))
        assert totals == {'1.2.3.4': 1}
    finally:
        store.close()


def test_ip_version():
    assert ip_version('1.2.3.4') == 4
    assert ip_version('2606:4700:4700::1111') == 6


def test_net_of():
    assert net_of('1.2.3.4') == '1.2.3.0/24'
    assert net_of('2606:4700:4700::1111') == '2606:4700:4700::/56'


def test_is_maybe_hacked():
    assert is_maybe_hacked('wordpress', 'https') is True
    assert is_maybe_hacked('', 'Mozilla wordpress https') is True
    assert is_maybe_hacked('wordpress', '') is False
    assert is_maybe_hacked('foo', 'bar') is False


def test_aggregate_store_ingest_and_dump(tmp_path):
    store = AggregateStore(str(tmp_path / 'agg.sqlite'))
    try:
        reporters = [Reporter(user) for user in USERS]
        asn_db = _FakeMMDB({'1.2.3.4': {'asn': 16509}, '1.2.3.5': {'asn': 16509}})
        loader = [_raw('1.2.3.4', 'bot'), _raw('1.2.3.4', 'bot'), _raw('1.2.3.5', 'attack')]

        store.ingest(loader=loader, reporters=reporters, asn_db_ip4=asn_db, asn_db_ip6=asn_db)

        totals = dict(store.totals_by('ip', min_reports=0))
        assert totals == {'1.2.3.4': 2, '1.2.3.5': 1}

        cats = store.category_counts_by('ip', threshold=0, min_reports=0)
        assert cats == {'1.2.3.4': {'bot': 2}, '1.2.3.5': {'attack': 1}}

        rows = store.fetch_ips(min_reports=0)
        assert len(rows) == 2
    finally:
        store.close()
