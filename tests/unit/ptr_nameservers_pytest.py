# pylint: disable=protected-access
import riskdb.builder.enrich_data as enrich


def test_has_ipv6_returns_bool():
    assert isinstance(enrich._has_ipv6_connectivity(), bool)


def test_default_with_ipv6(monkeypatch):
    monkeypatch.setattr(enrich, 'PTR_NAMESERVERS_FILE', '')
    monkeypatch.setattr(enrich, '_has_ipv6_connectivity', lambda: True)
    ns = enrich.load_ptr_nameservers()
    assert ns == list(enrich.PTR_NAMESERVERS_DEFAULT_V4) + list(enrich.PTR_NAMESERVERS_DEFAULT_V6)


def test_default_without_ipv6(monkeypatch):
    monkeypatch.setattr(enrich, 'PTR_NAMESERVERS_FILE', '')
    monkeypatch.setattr(enrich, '_has_ipv6_connectivity', lambda: False)
    ns = enrich.load_ptr_nameservers()
    assert ns == list(enrich.PTR_NAMESERVERS_DEFAULT_V4)


def test_file_parsing(monkeypatch, tmp_path):
    f = tmp_path / 'ns.txt'
    f.write_text('# comment\n\n1.1.1.1\n2606:4700:4700::1111\n')
    monkeypatch.setattr(enrich, 'PTR_NAMESERVERS_FILE', str(f))
    monkeypatch.setattr(enrich, '_has_ipv6_connectivity', lambda: True)
    ns = enrich.load_ptr_nameservers()
    assert ns == ['1.1.1.1', '2606:4700:4700::1111']


def test_file_filters_v6_without_ipv6(monkeypatch, tmp_path):
    f = tmp_path / 'ns.txt'
    f.write_text('1.1.1.1\n2606:4700:4700::1111\n')
    monkeypatch.setattr(enrich, 'PTR_NAMESERVERS_FILE', str(f))
    monkeypatch.setattr(enrich, '_has_ipv6_connectivity', lambda: False)
    ns = enrich.load_ptr_nameservers()
    assert ns == ['1.1.1.1']
