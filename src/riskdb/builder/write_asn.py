from json import dumps as json_dumps

from riskdb.config import BUILD_DIR, RISK_CATEGORIES
from riskdb.builder.util import log
from riskdb.builder.obj.asn import compute_asn_info, get_asn_kind
from riskdb.builder.config import DB_LEVELS, WRITE_MIN_REPORTS

MIN_REPORTS = WRITE_MIN_REPORTS['asn']


def _asn_info(asn: int, lookup_lists: dict) -> dict:
    try:
        return compute_asn_info(asn, lookup_lists)

    except KeyError:
        return {}


def _relative_by_ipv4(report_count: int, info: dict) -> dict:
    if 'ipv4' not in info:
        return {}

    rel_ip4 = round(report_count / (info['ipv4'] + 1), 5)
    if str(rel_ip4).find('-') != -1:
        rel_ip4 = 0.0

    return {'relative_by_ipv4': rel_ip4}


def build_dbs_asn(store, lookup_lists: dict):
    for threshold, key in DB_LEVELS.items():
        log(f"Building type 'asn-{key}'")
        json_out = {}
        totals = store.totals_by(column='asn', min_reports=MIN_REPORTS)
        cat_counts = store.category_counts_by(column='asn', threshold=threshold, min_reports=MIN_REPORTS)

        for asn, total in totals:
            info = _asn_info(asn, lookup_lists)
            reports = {c: cat_counts.get(asn, {}).get(c) for c in RISK_CATEGORIES if cat_counts.get(asn, {}).get(c, 0) > 0}

            json_out[asn] = {
                'kind': get_asn_kind(asn, lookup_lists),
                'reports': {
                    **reports,
                    **_relative_by_ipv4(report_count=total, info=info),
                    'sum': total,
                },
                'info': info,
            }

        log(f"Writing type 'network-{key}'")
        _write_asn(key=key, json_out=json_out)


def _write_asn(key: str, json_out: dict):
    asn_out = f'{BUILD_DIR}/risk_asn_{key}.json'
    json_out = dict(sorted(json_out.items(), key=lambda item: item[1]['reports']['sum'], reverse=True))
    with open(asn_out, 'w', encoding='utf-8') as f:
        f.write(json_dumps(json_out, indent=2))

    if key == 'all':
        asn_kind_out = f'{BUILD_DIR}/risk_asn_kind.json'
        asn_kindy = {}

        for asn in json_out:
            if len(json_out[asn]['kind']) > 0:
                asn_kindy[asn] = json_out[asn]

        with open(asn_kind_out, 'w', encoding='utf-8') as f:
            f.write(json_dumps(asn_kindy, indent=2))
            del asn_kindy
