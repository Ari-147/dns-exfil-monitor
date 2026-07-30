# Project: DNS Exfiltration Monitor

## What this is
A local DNS proxy/sniffer that logs every outbound DNS query, computes
Shannon entropy on subdomain labels to catch DNS tunneling (high-entropy
subdomains like a7f3k9d2.badguy.com vs legitimate api.github.com), maps
queries to the owning process, and alerts on statistical outliers —
unusually high entropy combined with unusually high query frequency —
rather than matching against a threat feed.

## Rules for the agent
- Build only what's asked in the current phase. No extra features or
  polish beyond scope unless asked.
- Prefer editing existing files over rewriting from scratch.
- Ask before adding a new dependency not listed below.
- Keep functions small and single-purpose; no premature abstraction.
- Concise code, minimal comments.
- Use config.py for all tunable values (thresholds, window sizes, paths).
  No magic numbers scattered in code.
- This requires raw socket access: sniffer.py and anything using scapy's
  sniff() must be run with sudo. Note this in relevant docstrings/README.

## Tech stack (fixed — do not substitute)
- Python 3.11+
- scapy for packet capture (UDP port 53, DNS question parsing)
- psutil for port -> PID -> process-name mapping via psutil.net_connections()
  (same underlying mechanism as netstat/lsof -i, done natively instead of
  shelling out and parsing fragile text output)
- SQLite (stdlib sqlite3) for query + alert logging
- matplotlib for entropy histograms on alert (saved to data/, not shown live)
- Flask for the localhost dashboard (JSON API + one static HTML page)
- Target OS: macOS/Linux. Not designed for Windows.

## Folder structure
dns-exfil-monitor/
├── CLAUDE.md
├── requirements.txt
├── config.py
├── main.py
├── capture/
│   └── sniffer.py
├── analysis/
│   └── entropy.py
├── mapping/
│   └── process_map.py
├── detection/
│   ├── rate_limiter.py
│   └── rules.py
├── alerts/
│   └── notifier.py
├── storage/
│   └── db.py
├── web/
│   ├── server.py      Flask app: JSON API + serves static/index.html
│   └── static/
│       └── index.html Structure-only HTML + vanilla JS, no CSS/styling
├── data/              # gitignored: dns_log.db, histograms/
└── tests/

## Build phases (one phase per session, in order)
1. Raw capture: sniff UDP 53, parse DNS question, print domains live
2. Entropy scoring on subdomain labels + rolling per-source-IP storage
3. Process-to-network mapping (port -> PID -> process name)
4. Sliding-window burst detector (unique high-entropy domains per window)
5. Rule engine combining entropy + frequency + process allowlist, plus a
   report command for reviewing/tuning against real traffic
6. Web dashboard: Flask JSON API over the log plus a structure-only HTML
   page for the live query feed, alert review, stats and histograms

## Data contracts (keep stable across phases)
- DNS Query record: {timestamp, src_ip, src_port, pid, process_name,
  domain, entropy, query_type}
- Alert record: {timestamp, pid, process_name, reason, entropy,
  unique_domain_count, window_seconds, reviewed, false_positive}

## Config values (config.py, all tunable)
- ENTROPY_THRESHOLD (default 4.5)
- BURST_WINDOW_SECONDS (default 5)
- BURST_DOMAIN_THRESHOLD (default 20)
- FREQUENCY_THRESHOLD_PER_MIN (default 10)
- RING_BUFFER_SIZE (default 100, queries kept per source IP)
- ALLOWLIST_PROCESSES (default [], e.g. systemd-resolved, mDNSResponder —
  meant to be tuned by the user, not hardcoded by the agent)
- DB_PATH (default ./data/dns_log.db)
