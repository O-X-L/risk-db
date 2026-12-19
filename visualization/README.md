# Data Visualization

Modern, dark-themed visualization examples for the latest data here: [www.risk.oxl.app](https://www.risk.oxl.app)

Each example is a single self-contained HTML file. Start the bundled test-webserver to serve the JSON data:

```bash
python3 test_server.py
```

- [World Map](#world-map) — `world_map.html` (svgMap)
- [Top ASNs](#asn-stacked-bar-chart) — `asn_chart.html` (Apache ECharts)
- [Top Networks](#network-tree-chart) — `net_tree.html` (Apache ECharts)

---

## World Map

Choropleth world map of reported abuse per country. It uses [StephanWagner/svgMap](https://github.com/StephanWagner/svgMap).

Usage:

1. Download the pre-built visualization-data: [chart_world_map.json](https://risk.oxl.app/file/chart_world_map.json)

  **OR:**

  * Download the free [IPInfo country database](https://ipinfo.io/products/free-ip-database)

  * Generate the JSON file

      ```bash
      python3 world_map.py -c ~/Downloads/ipinfo_lite.mmdb -4 ~/Downloads/risk_ip4_med.json -6 ~/Downloads/risk_ip6_med.json
      ```

2. For testing - run the minimal python3 webserver to enable JS to access the JSON file:

    ```bash
    python3 test_server.py
    ```

3. Open the file in your browser: [http://localhost:8000/world_map.html](http://localhost:8000/world_map.html)

<img src="https://raw.githubusercontent.com/O-X-L/risk-db/refs/heads/latest/visualization/world_map_example.webp" alt="World Map Example" width="800"/>

---

## ASN Stacked Bar Chart

Stacked horizontal bar chart of the top 30 ASNs by reported abuse. Each ASN is one bar split into its report categories and colored per category.

Hover a bar for details (ASN/org, country, kind, IPv4/IPv6 addresses, relative reports, per-category counts and links). It uses [Apache ECharts](https://echarts.apache.org/).

Usage:

1. Copy the `risk_asn_med.json` into this directory

2. For testing - run the minimal python3 webserver to enable JS to access the JSON file:

    ```bash
    python3 test_server.py
    ```

3. Open the file in your browser: [http://localhost:8000/asn_chart.html](http://localhost:8000/asn_chart.html)

<img src="https://raw.githubusercontent.com/O-X-L/risk-db/refs/heads/latest/visualization/asn_chart_example.webp" alt="ASN Chart Example" width="800"/>

---

## Network Tree-Chart

Treemap of the top 30 networks by reported abuse, colored by reputation. It uses [Apache ECharts](https://echarts.apache.org/).

Usage:

1. Download the pre-built visualization-data: [chart_net_tree.json](https://risk.oxl.app/file/chart_net_tree.json)

  **OR:**

  * Download the free [IPInfo ASN database](https://ipinfo.io/products/free-ip-database)

  * Generate the JSON file

      ```bash
      python3 net_tree.py -a ~/Downloads/ipinfo_lite.mmdb -n ~/Downloads/risk_net4_med.json
      ```

2. For testing - run the minimal python3 webserver to enable JS to access the JSON file:

    ```bash
    python3 test_server.py
    ```

3. Open the file in your browser: [http://localhost:8000/net_tree.html](http://localhost:8000/net_tree.html)

<img src="https://raw.githubusercontent.com/O-X-L/risk-db/refs/heads/latest/visualization/net_tree_example.webp" alt="Net Tree Example" width="800"/>
