# pylint: disable=R0915,R0914

from pathlib import Path
from time import sleep, time
from threading import Lock, Thread
from os import system as os_shell
from json import JSONDecodeError
from json import loads as json_loads
from json import dumps as json_dumps
from ipaddress import ip_address, AddressValueError
from socket import socket, AF_INET6, SOCK_DGRAM

from oxl_utils.ps import wait_for_threads
from dns.resolver import Resolver, NoAnswer, NXDOMAIN, LifetimeTimeout, NoNameservers
from dns.exception import SyntaxError as DNSSyntaxError
from netaddr.ip import IPNetwork, cidr_merge
from netaddr.core import AddrFormatError, AddrConversionError

from riskdb.builder.util import log
from riskdb.config import KIND_FILES
from riskdb.builder.obj.ip import compute_ip_kind
from riskdb.builder.obj.asn import get_asn_kind
from riskdb.builder.config import CACHE_FILE_PTR, ASN_JSON_FILE, TOR_EXIT_NODE_LIST, PTR_LOOKUP_THREADS, \
    PTR_CACHE_DAYS, PTR_STATUS_COUNT, PTR_NAMESERVERS_DEFAULT_V4, PTR_NAMESERVERS_DEFAULT_V6, \
    PTR_NAMESERVERS_FILE, PTR_RATE_PER_NAMESERVER, PTR_MAX_QUERY_RETRIES, VPN_URLS, DOWNLOAD_TIMEOUT

now = int(time())
ptr_cache_lock = Lock()
PTR_CACHE_SEC = PTR_CACHE_DAYS * 24 * 60 * 60


def _has_ipv6_connectivity() -> bool:
    # probe whether this host can reach IPv6 at all (UDP connect does not send
    # packets - it just checks that an IPv6 route exists)
    try:
        s = socket(AF_INET6, SOCK_DGRAM)

    except OSError:
        return False

    try:
        s.connect(('2606:4700:4700::1111', 53))

    except OSError:
        return False

    finally:
        s.close()

    return True


def load_ptr_nameservers() -> list[str]:
    has_ipv6 = _has_ipv6_connectivity()

    if PTR_NAMESERVERS_FILE != '' and Path(PTR_NAMESERVERS_FILE).is_file():
        ns = []
        with open(PTR_NAMESERVERS_FILE, 'r', encoding='utf-8') as f:
            for line in f.readlines():
                line = line.strip()
                if line == '' or line.startswith('#'):
                    continue

                ns.append(line)

        # drop IPv6 nameservers when the host has no IPv6 connectivity
        if not has_ipv6:
            ns = [n for n in ns if n.find(':') == -1]

    else:
        ns = list(PTR_NAMESERVERS_DEFAULT_V4)
        if has_ipv6:
            ns.extend(PTR_NAMESERVERS_DEFAULT_V6)

    return ns


class ResolverSlot:
    # one dnspython Resolver per nameserver so a given server is queried by
    # at most one thread at a time (also enforces the per-server rate-limit)
    def __init__(self, nameserver: str, rate_per_server: int):
        self.resolver = Resolver(configure=False)
        self.resolver.nameservers = [nameserver]
        self.resolver.lifetime = 1.0
        self.resolver.timeout = 1.0

        self.min_interval = 1.0 / rate_per_server
        self.last = 0.0
        self.lock = Lock()

    def resolve_address(self, ip: str):
        with self.lock:
            now_ts = time()
            wait = self.last + self.min_interval - now_ts
            if wait > 0:
                sleep(wait)

            self.last = time()
            return self.resolver.resolve_address(ip)


class ResolverPool:
    def __init__(self, nameservers: list[str], rate_per_server: int):
        self.slots = [ResolverSlot(ns, rate_per_server) for ns in nameservers]
        self.counter = 0
        self.lock = Lock()

    def resolve_address(self, ip: str):
        with self.lock:
            slot = self.slots[self.counter % len(self.slots)]
            self.counter += 1

        return slot.resolve_address(ip)


def load_lookup_list_asn() -> dict:
    # source: https://github.com/O-X-L/geoip-asn
    with open(ASN_JSON_FILE, 'r', encoding='utf-8') as f:
        return json_loads(f.read())


def load_vpn_ips() -> list[IPNetwork]:
    vpn_file = '/tmp/vpns.txt'
    os_shell(
        f"wget -q --connect-timeout={DOWNLOAD_TIMEOUT} -O {vpn_file}.tmp {VPN_URLS['apple']} &&"
        f"tail -n +2 {vpn_file}.tmp | cut -d ',' -f1 | sort | uniq > {vpn_file}"
    )
    os_shell(
        f"wget -q --connect-timeout={DOWNLOAD_TIMEOUT} -O {vpn_file}.tmp {VPN_URLS['mullvad']} &&"
        f"jq -r '.[][] | try .[] | try .ipv4_addr_in' < {vpn_file}.tmp | sort | uniq >> {vpn_file} &&"
        f"jq -r '.[][] | try .[] | try .ipv6_addr_in' < {vpn_file}.tmp | sort | uniq >> {vpn_file}"
    )
    os_shell(
        f"wget -q --connect-timeout={DOWNLOAD_TIMEOUT} -O {vpn_file}.tmp {VPN_URLS['pia']} &&"
        f"tail -n +2 {vpn_file}.tmp | cut -d ',' -f1 | sort | uniq >> {vpn_file}"
    )

    # NOTE: using netaddr to allow for subnet-merging where possible
    nets = []
    with open(vpn_file, 'r', encoding='utf-8') as f:
        for net in f.readlines():
            try:
                nets.append(IPNetwork(net.strip()))

            except (AddrFormatError, AddrConversionError, ValueError):
                continue

    return cidr_merge(nets)


def load_lookup_lists() -> dict:
    lookup_lists = {}
    tor_exit_node_file = '/tmp/tor_exit_nodes.txt'
    os_shell(f'wget -q -O {tor_exit_node_file} {TOR_EXIT_NODE_LIST}')

    with open(tor_exit_node_file, 'r', encoding='utf-8') as f:
        lookup_lists['tor'] = []
        for ip in f.readlines():
            try:
                ip = ip.strip()
                ip_address(ip)
                lookup_lists['tor'].append(ip)

            except AddressValueError:
                continue

    lookup_lists['vpns'] = load_vpn_ips()
    lookup_lists['asn'] = load_lookup_list_asn()

    # creation of these files has yet to be automated
    for k, v in KIND_FILES.items():
        lookup_lists[k] = []
        if not Path(v).is_file():
            log(f'WARN: Failed to load lookup-list of kind {k}')
            continue

        with open(v, 'r', encoding='utf-8') as f:
            for l in f.readlines():
                try:
                    lookup_lists[k].append(int(l.strip()))

                except ValueError:
                    continue

    return lookup_lists


def _load_ptr_cache() -> dict:
    ptrs = {}
    if Path(CACHE_FILE_PTR).is_file():
        with open(CACHE_FILE_PTR, 'r', encoding='utf-8') as f:
            try:
                ptrs_raw = json_loads(f.read())
                for ip, ptr_ts in ptrs_raw.items():
                    if 't' not in ptr_ts or not isinstance(ptr_ts['t'], int) or 'p' not in ptr_ts:
                        continue

                    if (ptr_ts['t'] + PTR_CACHE_SEC) > now:
                        ptrs[ip] = ptr_ts['p']

            except (JSONDecodeError, ValueError, KeyError, TypeError) as e:
                log(f'WARN: Failed to load PTR-cache (Error: {e})')

    return ptrs


def _save_ptr_cache(ptrs: dict):
    current = {}
    new = {}

    cache_file = Path(CACHE_FILE_PTR)
    if not cache_file.parent.is_dir():
        cache_file.parent.mkdir()

    if cache_file.is_file():
        with open(CACHE_FILE_PTR, 'r', encoding='utf-8') as f:
            try:
                current = json_loads(f.read())

            except JSONDecodeError:
                log('WARN: Failed to load PTR-cache')

    for ip, ptr in ptrs.items():
        if ip not in current or 't' not in current[ip] or not isinstance(current[ip]['t'], int):
            ts = now

        elif (current[ip]['t'] + PTR_CACHE_SEC) > now:
            # was just updated
            ts = now

        else:
            # making sure we keep the existing timestamp so the cache gets invalidated some day
            ts = current[ip]['t']

        new[ip] = {'p': ptr, 't': ts}

    with open(CACHE_FILE_PTR, 'w', encoding='utf-8') as f:
        f.write(json_dumps(new, indent=2))


def query_ptrs(store, lookup_lists: dict):
    pool = ResolverPool(nameservers=load_ptr_nameservers(), rate_per_server=PTR_RATE_PER_NAMESERVER)

    def _ptr_lookup(_ip: str, _asn: int):
        ptr = ''
        resolved = False
        for _ in range(PTR_MAX_QUERY_RETRIES + 1):
            try:
                ptr = [_r.to_text() for _r in pool.resolve_address(_ip)][0].strip()
                resolved = True
                break

            except (IndexError, NXDOMAIN):
                # no PTR record - definitive answer
                resolved = True
                break

            except (NoAnswer, DNSSyntaxError, NoNameservers, LifetimeTimeout):
                # retry (possibly with a different nameserver)
                continue

        kind = compute_ip_kind(
            ip=_ip, asn_kind=get_asn_kind(_asn, lookup_lists), ptr=ptr or None, lookup_lists=lookup_lists,
        )

        with ptr_cache_lock:
            if resolved:
                ptrs[_ip] = ptr

            processing.remove(_ip)
            results.append((_ip, ptr, kind))

    ia = 0
    ir = 0
    threads = []
    processing = []
    results = []
    pending = []
    ptrs = _load_ptr_cache()

    def _flush_pending():
        if len(pending) == 0:
            return

        store.set_ptr_batch(pending)
        pending.clear()

    try:
        for ip, asn in store.iter_ips():
            ia += 1

            # collect worker results
            if len(results) > 0:
                with ptr_cache_lock:
                    batch = list(results)
                    results.clear()

                pending.extend(batch)

            # already cached -> no query needed, just fill the aggregate store
            if ip in ptrs:
                ptr = ptrs[ip]
                kind = compute_ip_kind(
                    ip=ip, asn_kind=get_asn_kind(asn, lookup_lists),
                    ptr=ptr or None, lookup_lists=lookup_lists,
                )
                pending.append((ip, ptr, kind))

            else:
                # wait for thread-queue
                while True:
                    finished = [t for t in threads if not t.is_alive()]
                    for t in finished:
                        threads.remove(t)

                    if len(threads) < PTR_LOOKUP_THREADS:
                        break

                    sleep(0.005)

                if ip in processing:
                    continue

                ir += 1
                if ir % PTR_STATUS_COUNT == 0:
                    log(
                        f'Querying.. {ir:_} ('
                        f'rpq {round(ia / ir, 2)} | {ia:_} ips | {len(ptrs):_} ptrs)')

                with ptr_cache_lock:
                    processing.append(ip)

                t = Thread(
                    target=_ptr_lookup,
                    kwargs={'_ip': ip, '_asn': asn},
                )
                threads.append(t)
                t.start()

            if len(pending) >= 5000:
                _flush_pending()

    except KeyboardInterrupt:
        wait_for_threads(threads, timeout=60)
        _flush_pending()
        _save_ptr_cache(ptrs)
        raise

    wait_for_threads(threads, timeout=60)

    with ptr_cache_lock:
        batch = list(results)
        results.clear()

    pending.extend(batch)
    _flush_pending()
    _save_ptr_cache(ptrs)


def get_ptrs_from_cache() -> dict:
    return _load_ptr_cache()


def fill_ptrs_from_cache(store, lookup_lists: dict):
    # RISKDB_QUERY_PTR=0 mode: fill ptr/kind into the aggregate store from the cache only
    ptrs = _load_ptr_cache()
    rows = []
    for ip, asn in store.iter_ips():
        ptr = ptrs.get(ip, '')
        kind = compute_ip_kind(
            ip=ip, asn_kind=get_asn_kind(asn, lookup_lists), ptr=ptr or None, lookup_lists=lookup_lists,
        )
        rows.append((ip, ptr, kind))
        if len(rows) >= 5000:
            store.set_ptr_batch(rows)
            rows = []

    store.set_ptr_batch(rows)
