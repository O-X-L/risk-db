# pylint: disable=protected-access
from time import time

import riskdb.builder.ptr_cache as pc


def test_save_and_load_roundtrip(tmp_path):
    cache = pc.PtrCache(str(tmp_path / 'cache.sqlite'))
    try:
        now_ts = int(time())
        cache.save({'1.2.3.4': 'host.example.com', '5.6.7.8': ''}, now_ts)
        assert cache.load(now_ts) == {'1.2.3.4': 'host.example.com', '5.6.7.8': ''}
    finally:
        cache.close()


def test_expired_entries_deleted(tmp_path):
    cache = pc.PtrCache(str(tmp_path / 'cache.sqlite'))
    try:
        now_ts = int(time())
        expired = now_ts - pc.PTR_CACHE_DAYS * 24 * 60 * 60 - 10
        cache.save({'1.2.3.4': 'old.example.com'}, expired)
        cache.save({'5.6.7.8': 'fresh.example.com'}, now_ts)

        # load() must return only fresh entries ...
        assert cache.load(now_ts) == {'5.6.7.8': 'fresh.example.com'}

        # ... and physically delete the expired row
        remaining = cache.conn.execute('SELECT ip FROM ptr_cache').fetchall()
        assert remaining == [('5.6.7.8',)]
    finally:
        cache.close()


def test_save_updates_existing_entry(tmp_path):
    cache = pc.PtrCache(str(tmp_path / 'cache.sqlite'))
    try:
        now_ts = int(time())
        cache.save({'1.2.3.4': 'old.example.com'}, now_ts - 100)
        cache.save({'1.2.3.4': 'new.example.com'}, now_ts)
        assert cache.load(now_ts) == {'1.2.3.4': 'new.example.com'}
    finally:
        cache.close()
