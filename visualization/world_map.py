#!/usr/bin/env python3

# data to visualize with svgmap: https://stephanwagner.me/create-world-map-charts-with-svgmap#svgMapDemoGDP

from argparse import ArgumentParser
from json import loads as json_loads
from json import dumps as json_dumps
from pathlib import Path

from maxminddb import open_database as mmdb_database

SRC_PATH = Path(__file__).resolve().parent
HIGHLIGHT_TOP_N = 20
CATEGORIES = ['sum', 'bot', 'probe', 'rate', 'attack', 'crawler', 'spam', 'malware']

# todo: add change to last month
DATA = {
    'targetElementID': 'svgMap',
    # modern dark color ramp (low -> high) with log scale for the huge value range
    'colorMin': '#334155',
    'colorMax': '#ef4444',
    'colorNoData': '#1e293b',
    'ratioType': 'log',
    'flagType': 'emoji',
    'noDataText': 'No reports',
    'data': {
        'applyData': 'sum',
        'data': {
            'sum': {
                'name': 'Reported abuse originating from this country',
                'format': '{0}',
                'thousandSeparator': '.',
                'thresholdMax': 2,
                'thresholdMin': 1
            },
            'bot': {
                'name': 'Reported bots',
                'format': '{0}',
            },
            'probe': {
                'name': 'Reported probes/scanners',
                'format': '{0}',
            },
            'rate': {
                'name': 'Reported rate-limit hits',
                'format': '{0}',
            },
            'attack': {
                'name': 'Reported attacks',
                'format': '{0}',
            },
            'crawler': {
                'name': 'Reported crawlers',
                'format': '{0}',
            },
            'spam': {
                'name': 'Reported spam',
                'format': '{0}',
            },
            'malware': {
                'name': 'Reported malware',
                'format': '{0}',
            },
            'ip4': {
                'name': 'Reports from IPv4',
                'format': '{0}',
            },
            'ip6': {
                'name': 'Reports from IPv6',
                'format': '{0}',
            },
        },
        'values': {},
    }
}


# pylint: disable=E0606,R0915
def main():
    with open(args.file_ip4, 'r', encoding='utf-8') as f:
        raw4 = json_loads(f.read())

    with open(args.file_ip6, 'r', encoding='utf-8') as f:
        raw6 = json_loads(f.read())

    with mmdb_database(args.country_db) as m:
        for ipv, ipv_db in {'ip4': raw4, 'ip6': raw6}.items():
            for ip, v in ipv_db.items():
                ip_md = m.get(ip)
                if ip_md is None or 'country_code' not in ip_md:
                    # IP not present in the country-database (e.g. reserved/private IP)
                    continue

                country_code = ip_md['country_code']
                if country_code not in DATA['data']['values']:
                    DATA['data']['values'][country_code] = {c: 0 for c in CATEGORIES}
                    DATA['data']['values'][country_code]['ip4'] = 0
                    DATA['data']['values'][country_code]['ip6'] = 0

                for c in CATEGORIES:
                    if c in v['reports']:
                        DATA['data']['values'][country_code][c] += v['reports'][c]

                DATA['data']['values'][country_code][ipv] += v['reports']['sum']

    DATA['data']['values'] = dict(sorted(DATA['data']['values'].items(), key=lambda item: item[1]['sum'], reverse=True))
    with open(SRC_PATH / 'world_map.json', 'w', encoding='utf-8') as f:
        top_country_values = list(DATA['data']['values'].values())
        if len(top_country_values) > 0:
            threshold_idx = min(HIGHLIGHT_TOP_N, len(top_country_values) - 1)
            DATA['data']['data']['sum']['thresholdMax'] = top_country_values[0]['sum']
            DATA['data']['data']['sum']['thresholdMin'] = top_country_values[threshold_idx]['sum']

        f.write(json_dumps(DATA, indent=4))


if __name__ == '__main__':
    parser = ArgumentParser()
    parser.add_argument('-4', '--file-ip4', help='IPv4 JSON file to parse', default='risk_ip4_med.json', required=True)
    parser.add_argument('-6', '--file-ip6', help='IPv6 JSON file to parse', default='risk_ip6_med.json', required=True)
    parser.add_argument('-c', '--country-db', help='MMDB country data to use (IPInfo)', default='ipinfo_lite.mmdb', required=True)
    args = parser.parse_args()
    main()
