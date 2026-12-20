from os import environ

from riskdb.config import DL_DIR

INFO_CATEGORIES = ['hosting', 'vpn', 'proxy']
CATEGORIES = ['bot', 'probe', 'rate', 'attack', 'crawler', 'spam', 'malware']

# source: https://github.com/O-X-L/geoip-asn
ASN_JSON_FILE = DL_DIR / 'asn_full.json'  # https://geoip.oxl.app/file/asn_full.json.zip

# NOTE: you could also replace these IP-to-ASN DBs with ones from other providers..
ASN_MMDB_FILE_IP4 = DL_DIR / 'asn_ipv4_full.mmdb'  # https://geoip.oxl.app/file/asn_ipv4_full.mmdb.zip
ASN_MMDB_FILE_IP6 = DL_DIR / 'asn_ipv6_full.mmdb'  # https://geoip.oxl.app/file/asn_ipv6_full.mmdb.zip

MMDB_DESCRIPTION = 'OXL RISK-Database - risk.oxl.app (BSD-3-Clause)'
REPORT_COOLDOWN = 10  # sec
REPORT_DAYS = 30  # sliding window
TOR_EXIT_NODE_LIST = 'https://check.torproject.org/torbulkexitlist'
VPN_URLS = {
    'apple': 'https://mask-api.icloud.com/egress-ip-ranges.csv',
    'mullvad': 'https://api.mullvad.net/app/v1/relays',
    'pia': 'https://raw.githubusercontent.com/Lars-/PIA-servers/refs/heads/master/export.csv',
}
DOWNLOAD_TIMEOUT = 5  # do not wait forever if something changed (p.e. firewall blocks download)

PTR_LOOKUP_THREADS = 50
PTR_CACHE_DAYS = 30
# emit a progress line at most every N seconds while querying PTRs
PTR_STATUS_INTERVAL_SEC = int(environ.get('RISKDB_PTR_STATUS_INTERVAL', '60'))

# per-query DNS lifetime/timeout (sec). lowering this makes unresolvable IPs fail
# faster and therefore increases throughput, at the cost of a slightly higher
# chance of missing slow-but-valid answers.
PTR_LOOKUP_TIMEOUT = float(environ.get('RISKDB_PTR_TIMEOUT', '1.0'))
# persist the in-progress PTR-cache every N seconds so a crash/power-off only
# loses the last few minutes of lookups instead of the whole run.
PTR_CACHE_FLUSH_SEC = int(environ.get('RISKDB_PTR_FLUSH_SEC', '300'))

# max queries per second per nameserver - spread the load so resolvers do not block us
PTR_RATE_PER_NAMESERVER = 10
# optional file with one nameserver per line ('#' starts a comment). set via
# RISKDB_PTR_NAMESERVERS_FILE to override/extend the default list with many more resolvers.
PTR_NAMESERVERS_FILE = environ.get('RISKDB_PTR_NAMESERVERS_FILE', '')
# built-in list of public recursive resolvers (used when no file is provided).
# split by address-family so the IPv6 resolvers are only used when the host
# can actually reach IPv6 (see load_ptr_nameservers() in enrich_data.py).
# you can extend these lists freely - more resolvers => higher PTR-query throughput.
PTR_NAMESERVERS_DEFAULT_V4 = [
    # Cloudflare
    '1.1.1.1', '1.0.0.1',
    # Google
    '8.8.8.8', '8.8.4.4',
    # Quad9
    '9.9.9.9', '149.112.112.112',
    # OpenDNS
    '208.67.222.222', '208.67.220.220',
    # AdGuard
    '94.140.14.14', '94.140.15.15',
    # CleanBrowsing
    '185.228.168.9', '185.228.168.168',
    # Control D
    '76.76.2.0', '76.76.10.0', '76.223.122.150', '76.223.124.150',
    # Verisign
    '64.6.64.6', '64.6.65.6',
    # DNS.WATCH
    '84.200.69.80', '84.200.70.40',
    # Yandex
    '77.88.8.8', '77.88.8.1',
    # Comodo Secure
    '156.154.70.1', '156.154.71.1',
    # NextDNS
    '45.90.28.0', '45.90.30.0',
    # UncensoredDNS
    '91.239.100.100', '89.233.43.71',
]
PTR_NAMESERVERS_DEFAULT_V6 = [
    # Cloudflare
    '2606:4700:4700::1111', '2606:4700:4700::1001',
    # Google
    '2001:4860:4860::8888', '2001:4860:4860::8844',
    # Quad9
    '2620:fe::fe', '2620:fe::9',
    # OpenDNS
    '2620:119:35::35', '2620:119:53::53',
    # AdGuard
    '2a10:50c0::ad1:ff', '2a10:50c0::ad2:ff',
    # CleanBrowsing
    '2a0d:2a00:1::2', '2a0d:2a00:2::2',
    # Verisign
    '2620:74:1b::1:1', '2620:74:1c::2:2',
    # DNS.WATCH
    '2001:1608:10:25::1c04:b12f', '2001:1608:10:25::9249:d69b',
    # Yandex
    '2a02:6b8::feed:0ff', '2a02:6b8:0:1::feed:0ff',
    # Comodo Secure
    '2610:a1:1018::1', '2610:a1:1019::1',
    # NextDNS
    '2a07:a8c0::', '2a07:a8c1::',
    # UncensoredDNS
    '2001:67c:28a4::', '2a01:3a0:53:53::',
]

PTR_MAX_QUERY_RETRIES = 2  # lower to get faster query-times and lower error-rates
PTR_CACHE_DB_FILE = environ.get('RISKDB_PTR_CACHE_FILE', f"{environ['HOME']}/.cache/oxl-riskdb-cache-ptr.sqlite")
# intermediate SQLite store used to aggregate reports on disk (not in RAM)
AGGREGATE_DB_FILE = environ.get('RISKDB_DB_FILE', f"{environ['HOME']}/.cache/riskdb-aggregate.sqlite")

DB_LEVELS = {
    0: 'all',
    5: 'med',
    6: 'high',
}
WRITE_MIN_REPORTS = {
    'ip': 5,
    'net': 20,
    'asn': 50,
}
