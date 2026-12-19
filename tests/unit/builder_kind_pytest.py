from netaddr import IPNetwork

from riskdb.builder.obj.ip import compute_ip_kind
from riskdb.builder.obj.asn import compute_asn_info, get_asn_kind


def _lookup_lists(tor=None, vpns=None):
    return {'tor': tor or [], 'vpns': vpns or []}


def _asn_lookup(asn_data, kinds=None):
    l = {'asn': asn_data}
    for kind in ('hosting', 'vpn', 'scanner', 'crawler', 'isp', 'education'):
        l[kind] = (kinds or {}).get(kind, [])

    return l


def test_compute_ip_kind_inherits_asn_kind():
    k = compute_ip_kind('1.2.3.4', ['hosting'], None, _lookup_lists())
    assert 'hosting' in k


def test_compute_ip_kind_tor_from_lookup_list():
    k = compute_ip_kind('1.2.3.4', [], 'some.ptr.example', _lookup_lists(tor=['1.2.3.4']))
    assert 'tor' in k


def test_compute_ip_kind_vpn_from_net():
    k = compute_ip_kind('1.2.3.4', [], 'some.ptr.example', _lookup_lists(vpns=[IPNetwork('1.2.0.0/16')]))
    assert 'vpn' in k


def test_compute_ip_kind_hosting_from_ptr():
    k = compute_ip_kind('1.2.3.4', [], 'ec2-1-2-3-4.amazonaws.com', _lookup_lists())
    assert 'hosting' in k


def test_compute_ip_kind_tor_exit_from_ptr():
    k = compute_ip_kind('1.2.3.4', [], 'tor-exit.example.com', _lookup_lists())
    assert 'tor' in k


def test_compute_ip_kind_dynamic_from_ptr():
    k = compute_ip_kind('1.2.3.4', [], 'dynamic.example.com', _lookup_lists())
    assert 'dynamic' in k


def test_compute_asn_info():
    asn_data = {
        '16509': {
            'info': {'name': 'Amazon.com'},
            'organization': {
                'name': 'Amazon.com, Inc.', 'country': 'US', 'state': 'WA', 'website': 'https://www.amazon.com',
            },
            'contacts': {'noc': {'name': 'NOC'}},
            'ipv4': ['1.2.0.0/16'],
            'ipv6': ['2600::/20'],
        },
    }
    info = compute_asn_info(16509, _asn_lookup(asn_data))
    assert info['name'] == 'Amazon.com'
    assert info['org']['name'] == 'Amazon.com, Inc.'
    assert info['ipv4'] == 2 ** 16
    assert info['ipv6'] == 2 ** 108
    assert info['url']['ipinfo'] == 'https://ipinfo.io/AS16509'


def test_get_asn_kind_from_lookup_list():
    asn_data = {
        '39999': {
            'info': {'name': 'Some Hosting Co'},
            'organization': {'name': 'Some Hosting Co', 'country': '', 'state': '', 'website': ''},
        },
    }
    k = get_asn_kind(39999, _asn_lookup(asn_data, {'hosting': [39999]}))
    assert 'hosting' in k
