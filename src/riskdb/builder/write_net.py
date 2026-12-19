# pylint: disable=R0914

from json import dumps as json_dumps

from riskdb.config import BUILD_DIR, RISK_CATEGORIES
from riskdb.builder.util import log
from riskdb.builder.obj.asn import get_asn_kind
from riskdb.builder.obj.network import KIND_IP_INHERITANCE, KIND_IP_INHERITANCE_THRESHOLD, REPUTATION_IPS
from riskdb.builder.config import DB_LEVELS, WRITE_MIN_REPORTS

MIN_REPORTS = WRITE_MIN_REPORTS['net']


def _reputation(ipv: int, reported_ips: int) -> str:
    reputation = 'ok'
    for k, v in REPUTATION_IPS[str(ipv)].items():
        if reported_ips > v:
            reputation = k
            break

    return reputation


def _net_kind(store, net: str, asn: int, lookup_lists: dict) -> list:
    kind = list(get_asn_kind(asn, lookup_lists))

    # inherit 'dynamic' (and other KIND_IP_INHERITANCE kinds) from the child-IPs
    if 'dynamic' in KIND_IP_INHERITANCE and 'dynamic' not in kind:
        fraction = store.net_dynamic_fraction(net)
        if fraction > KIND_IP_INHERITANCE_THRESHOLD:
            kind.append('dynamic')

    return kind


def build_dbs_net(store, lookup_lists: dict):
    net_asn = store.fetch_nets()

    for threshold, key in DB_LEVELS.items():
        log(f"Building type 'network-{key}'")
        json4 = {}
        json6 = {}
        totals = store.totals_by(column='net', min_reports=MIN_REPORTS)
        cat_counts = store.category_counts_by(column='net', threshold=threshold, min_reports=MIN_REPORTS)

        for net, total in totals:
            asn, reported_ips = net_asn.get(net, (0, 0))
            ipv = 6 if net.split('/')[0].find(':') != -1 else 4
            reports = {c: cat_counts.get(net, {}).get(c) for c in RISK_CATEGORIES if cat_counts.get(net, {}).get(c, 0) > 0}
            net_ip = net.split('/')[0]

            dump = {
                'reports': {
                    **reports,
                    'sum': total,
                },
                'reported_ips': reported_ips,
                'reputation': _reputation(ipv, reported_ips),
                'kind': _net_kind(store, net, asn, lookup_lists),
                'info': {
                    'url': {
                        'asn': f'https://risk.oxl.app/api/asn/{asn}',
                        'ipinfo_1': f'https://ipinfo.io/{net_ip}',
                        'ipinfo_2': f'https://ipinfo.io/AS{asn}/{net}',
                    },
                },
                'asn': asn,
            }

            if ipv == 4:
                json4[net] = dump

            else:
                json6[net] = dump

        log(f"Writing type 'network-{key}'")
        _write_nets(key=key, json6=json6, json4=json4)


def _write_nets(key: str, json4: dict, json6: dict):
    json4_out = f'{BUILD_DIR}/risk_net4_{key}.json'
    json4 = dict(sorted(json4.items(), key=lambda item: item[1]['reported_ips'], reverse=True))
    with open(json4_out, 'w', encoding='utf-8') as f:
        f.write(json_dumps(json4, indent=2))
        del json4

    json6_out = f'{BUILD_DIR}/risk_net6_{key}.json'
    json6 = dict(sorted(json6.items(), key=lambda item: item[1]['reported_ips'], reverse=True))
    with open(json6_out, 'w', encoding='utf-8') as f:
        f.write(json_dumps(json6, indent=2))
        del json6
