#!/usr/bin/env python3

# pylint: disable=C0413,R0915

from os import environ, remove
from pathlib import Path
from sys import path as sys_path

sys_path.append(str(Path(__file__).parent.parent.parent))

from maxminddb import open_database as mmdb_database

from riskdb.users import USERS
from riskdb.builder.util import log
from riskdb.builder.load_reports import FileLoader
from riskdb.builder.obj.reporter import Reporter
from riskdb.builder.enrich_data import query_ptrs, load_lookup_lists, fill_ptrs_from_cache
from riskdb.builder.sqlite_build import AggregateStore
from riskdb.builder.config import ASN_MMDB_FILE_IP4, ASN_MMDB_FILE_IP6, AGGREGATE_DB_FILE

from riskdb.builder.write_net import build_dbs_net
from riskdb.builder.write_asn import build_dbs_asn
from riskdb.builder.write_ip import build_dbs_ip


def main():
    log('Preparing')
    loader = FileLoader()

    log('Loading lookup-lists')
    lookup_lists = load_lookup_lists()

    reporters = [Reporter(user) for user in USERS]
    store = AggregateStore(AGGREGATE_DB_FILE)

    log('Loading Reports')
    with mmdb_database(ASN_MMDB_FILE_IP4) as asn_db_ip4, mmdb_database(ASN_MMDB_FILE_IP6) as asn_db_ip6:
        store.ingest(loader=loader, reporters=reporters, asn_db_ip4=asn_db_ip4, asn_db_ip6=asn_db_ip6)

    log('Querying PTRs')
    if 'RISKDB_QUERY_PTR' in environ and environ['RISKDB_QUERY_PTR'] == '0':
        # if you want to offload the PTR-cache-build step to another service/server
        fill_ptrs_from_cache(store=store, lookup_lists=lookup_lists)

    else:
        query_ptrs(store=store, lookup_lists=lookup_lists)

    log('Building and writing DBs')
    build_dbs_asn(store, lookup_lists)
    build_dbs_net(store, lookup_lists)
    build_dbs_ip(store)

    store.close()
    if environ.get('RISKDB_KEEP_DB', '0') != '1':
        try:
            remove(AGGREGATE_DB_FILE)
            remove(f'{AGGREGATE_DB_FILE}-wal')
            remove(f'{AGGREGATE_DB_FILE}-shm')

        except FileNotFoundError:
            pass

    log('Done')


if __name__ == '__main__':
    main()
