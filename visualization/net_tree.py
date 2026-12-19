#!/usr/bin/env python3

# data to visualize with echarts treemap: https://echarts.apache.org/examples/en/editor.html?c=treemap-simple

# pylint: disable=R0915

from argparse import ArgumentParser
from json import loads as json_loads
from json import dumps as json_dumps
from pathlib import Path

from maxminddb import open_database as mmdb_database

SRC_PATH = Path(__file__).resolve().parent
TOP_N = 30


# pylint: disable=E0606
def main():
    with open(args.file_net, 'r', encoding='utf-8') as f:
        raw = json_loads(f.read())

    # sort by 'reported_ips' (worst reputation first)
    sorted_nets = sorted(raw.items(), key=lambda item: item[1]['reported_ips'], reverse=True)[:TOP_N]

    out = []
    with mmdb_database(args.asn_db) as m:
        for net, infos in sorted_nets:
            ip = net.split('/', 1)[0]
            ip_md = m.get(ip)
            if ip_md is None:
                # IP not present in the ASN-database
                continue

            asn = str(ip_md.get('asn', '')).replace('AS', '')
            as_name = ip_md.get('as_name') or ip_md.get('name', '')

            info_url = infos.get('info', {}).get('url', infos.get('url', {}))
            entry = {
                'name': net,
                'value': infos['reports'].get('sum', 0),
                'reported_ips': infos.get('reported_ips', 0),
                'reputation': infos.get('reputation', 'ok'),
                'kind': infos.get('kind', []),
                'asn': int(asn) if asn.isdigit() else asn,
                'as_name': as_name,
                'reports': infos.get('reports', {}),
                'url': {
                    'oxl_net': f'https://risk.oxl.app/api/net/{ip}',
                    'oxl_asn': f'https://risk.oxl.app/api/asn/{asn}',
                    'ipinfo': info_url.get('ipinfo_1', ''),
                    'ipinfo_asn': f'https://ipinfo.io/AS{asn}',
                },
            }

            if 'country_code' in ip_md:
                entry['country'] = ip_md['country_code']

            out.append(entry)

    with open(SRC_PATH / 'net_tree.json', 'w', encoding='utf-8') as f:
        f.write(json_dumps(out, indent=2))


if __name__ == '__main__':
    parser = ArgumentParser()
    parser.add_argument('-a', '--asn-db', help='MMDB ASN data to use (OXL/IPInfo)', default='ipinfo_lite.mmdb', required=True)
    parser.add_argument('-n', '--file-net', help='IPv4 or IPv6 JSON file to parse', default='risk_net4_med.json', required=True)
    args = parser.parse_args()
    main()
