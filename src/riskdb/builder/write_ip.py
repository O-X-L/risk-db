# pylint: disable=R0915,R0914

import json
from pathlib import Path
from json import dumps as json_dumps
from os import remove as remove_file
from ipaddress import IPv4Address, AddressValueError

from netaddr import IPSet
from netaddr.ip import IPNetwork
from mmdb_writer import MMDBWriter

from riskdb.config import BUILD_DIR, RISK_CATEGORIES
from riskdb.builder.util import log
from riskdb.builder.obj.ip import IP_KIND_MAYBE_HACKED
from riskdb.builder.config import DB_LEVELS, WRITE_MIN_REPORTS, MMDB_DESCRIPTION

MIN_REPORTS = WRITE_MIN_REPORTS['ip']


def _ip_kind(kind_json: str, maybe_hacked: int) -> list:
    kind = json.loads(kind_json)
    if maybe_hacked and IP_KIND_MAYBE_HACKED not in kind:
        kind.append(IP_KIND_MAYBE_HACKED)

    return kind


def build_dbs_ip(store):
    for threshold, key in DB_LEVELS.items():
        log(f"Building type 'ip-{key}'")
        json4 = {}
        json6 = {}
        mmdb4 = MMDBWriter(ip_version=4, description=MMDB_DESCRIPTION)
        mmdb6 = MMDBWriter(ip_version=6, description=MMDB_DESCRIPTION)

        rows = store.fetch_ips(min_reports=MIN_REPORTS)
        cat_counts = store.category_counts_by(column='ip', threshold=threshold, min_reports=MIN_REPORTS)

        for ip, ptr, kind_json, maybe_hacked, asn, total in rows:
            reports = {c: cat_counts.get(ip, {}).get(c) for c in RISK_CATEGORIES if cat_counts.get(ip, {}).get(c, 0) > 0}

            dump = {
                'reports': {
                    **reports,
                    'sum': total,
                },
                'ptr': ptr,
                'kind': _ip_kind(kind_json, maybe_hacked),
                'info': {
                    'url': {
                        'net': f'https://risk.oxl.app/api/net/{ip}',
                        'ipinfo': f'https://ipinfo.io/{ip}',
                        'shodan': f'https://www.shodan.io/host/{ip}',
                        'asn': f'https://risk.oxl.app/api/asn/{asn}',
                    },
                },
                'asn': asn,
            }

            ip_set = IPSet(IPNetwork(ip))
            try:
                IPv4Address(ip)
                mmdb4.insert_network(ip_set, dump)
                json4[ip] = dump

            except AddressValueError:
                mmdb6.insert_network(ip_set, dump)
                json6[ip] = dump

        log(f"Writing type 'ip-{key}'")
        _write_nets(key=key, mmdb4=mmdb4, mmdb6=mmdb6, json6=json6, json4=json4)


def _write_nets(key: str, mmdb4: MMDBWriter, mmdb6: MMDBWriter, json4: dict, json6: dict):
    mmdb4_out = f'{BUILD_DIR}/risk_ip4_{key}.mmdb'
    if Path(mmdb4_out).is_file():
        remove_file(mmdb4_out)

    mmdb4.to_db_file(mmdb4_out)
    del mmdb4

    mmdb6_out = f'{BUILD_DIR}/risk_ip6_{key}.mmdb'
    if Path(mmdb6_out).is_file():
        remove_file(mmdb6_out)

    mmdb6.to_db_file(mmdb6_out)
    del mmdb6

    json4_out = f'{BUILD_DIR}/risk_ip4_{key}.json'
    json4 = dict(sorted(json4.items(), key=lambda item: item[1]['reports']['sum'], reverse=True))
    with open(json4_out, 'w', encoding='utf-8') as f:
        f.write(json_dumps(json4, indent=2))
        del json4

    json6_out = f'{BUILD_DIR}/risk_ip6_{key}.json'
    json6 = dict(sorted(json6.items(), key=lambda item: item[1]['reports']['sum'], reverse=True))
    with open(json6_out, 'w', encoding='utf-8') as f:
        f.write(json_dumps(json6, indent=2))
        del json6
