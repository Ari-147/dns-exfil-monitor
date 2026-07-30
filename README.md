# dns-exfil-monitor

A local DNS monitor that catches DNS tunneling by statistics rather than by
threat feed. It sniffs every outbound DNS query on UDP 53, scores the Shannon
entropy of the subdomain labels, attributes the query to the process that sent
it, and alerts when one process combines unusually high entropy with an
unusually high query rate.

The signal it looks for is the shape of tunneled data, not a known-bad name:

```
api.github.com              subdomain "api"              entropy 1.58  normal
a7f3k9d2x1qvb5mw.badguy.com subdomain "a7f3k9d2x1qvb5mw"  entropy 4.00  suspicious
```

A single high-entropy lookup is not interesting on its own — CDNs and
cloud services emit them constantly. A process emitting them *in volume* is.

> **Authorized use only.** Capture requires root and reads all DNS traffic on
> the interface. Only run this on machines and networks you own or are
> explicitly authorized to monitor.

## How detection works

Each captured query flows through the pipeline in order:

1. **Capture** (`capture/sniffer.py`) — scapy sniffs `udp port 53`, keeps only
   DNS questions (`qr == 0`), and de-duplicates the copies you get when
   sniffing every interface at once.
2. **Entropy** (`analysis/entropy.py`) — Shannon entropy in bits/char over the
   labels left of the registrable domain. `a.b.example.com` scores `"ab"`;
   a bare `example.com` has no subdomain and scores `0.0`.
3. **Process mapping** (`mapping/process_map.py`) — the query's source port is
   matched against `psutil.net_connections(kind="udp")` to get a PID, then a
   process name. Same mechanism as `lsof -i`, done natively.
4. **Burst tracking** (`detection/rate_limiter.py`) — a per-`(pid,
   process_name)` sliding window of high-entropy queries over the last
   `BURST_WINDOW_SECONDS`, giving a unique-domain count for the alert record.
5. **Rule engine** (`detection/rules.py`) — a query alerts only when **all**
   hold:
   - the process is not in `ALLOWLIST_PROCESSES`,
   - the process is not in alert cooldown,
   - subdomain entropy `> ENTROPY_THRESHOLD`,
   - the process made `> FREQUENCY_THRESHOLD_PER_MIN` queries in the last 60s.
6. **Alerting** (`alerts/notifier.py`) — writes the alert to SQLite, prints it
   to stderr, and saves a matplotlib histogram of that process's recent entropy
   scores to `data/histograms/<timestamp>_<pid>.png`.

Every query is logged either way; only the alert decision is filtered.

## Requirements

- Python 3.11+
- macOS or Linux. **Not designed for Windows** — capture and process
  attribution both depend on POSIX-style privileged socket access.
- Root for capture (see [Privileges](#privileges))

## Install

```sh
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Dependencies: `scapy` (capture), `psutil` (process mapping), `matplotlib`
(histograms), `flask` (dashboard). SQLite comes from the stdlib.

## Usage

```sh
# capture live — needs root
sudo python main.py sniff
sudo python main.py sniff --iface en0     # single interface

# review what it found — no root needed
python main.py report                     # last 24h
python main.py report --hours 1

# triage an alert by id
python main.py review 7
python main.py review 7 --false-positive

# web dashboard on http://127.0.0.1:5000
python main.py serve
```

`sniff` prints a line per query and an `ALERT` line per detection:

```
Process curl (pid 4412) queried a7f3k9d2x1qvb5mw.badguy.com (entropy 4.00)
ALERT curl (pid 4412): entropy 4.00 > 3.6, 24 queries/min, 18 unique high-entropy domains in 5s
```

`report` summarizes alerts, top alerting processes, top high-entropy domains,
and your false-positive rate so far — this is the view you tune against.

## Dashboard

`python main.py serve` starts Flask on `127.0.0.1:5000`. It reads and writes
SQLite only, never raw sockets, so it needs no root. It is single-user
localhost with **no authentication** — do not expose it beyond loopback.

The page polls the live query feed every 3s, alerts on demand, and stats every
30s. Clicking an alert row loads its entropy histogram.

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/` | GET | the dashboard page |
| `/api/queries?limit=50` | GET | most recent queries, newest first |
| `/api/alerts?filter=all` | GET | alerts; filter is `all`, `unreviewed`, or `false_positive` |
| `/api/alerts/<id>/review` | POST | body `{"false_positive": bool}` — marks reviewed |
| `/api/stats?hours=24` | GET | same summary object `report` prints |
| `/api/histograms/<file>` | GET | a saved histogram PNG |

The server runs single-threaded on purpose: `storage/db.py` holds one SQLite
connection bound to its thread.

## Configuration

All tunables live in `config.py` — no thresholds are hardcoded elsewhere.

| Setting | Default | Meaning |
| --- | --- | --- |
| `ENTROPY_THRESHOLD` | `3.6` | subdomain entropy (bits/char) above which a query counts as high-entropy |
| `BURST_WINDOW_SECONDS` | `5` | sliding window for unique-domain counting, and the per-process alert cooldown |
| `BURST_DOMAIN_THRESHOLD` | `15` | declared for burst tuning; not currently read by the rule engine |
| `FREQUENCY_THRESHOLD_PER_MIN` | `10` | queries/min by one process above which the rate condition trips |
| `RING_BUFFER_SIZE` | `100` | queries kept per source when looking back |
| `ALLOWLIST_PROCESSES` | `[]` | process names never alerted on, e.g. `systemd-resolved`, `mDNSResponder` — yours to fill in |
| `DB_PATH` | `./data/dns_log.db` | SQLite log |
| `HISTOGRAM_DIR` | `./data/histograms` | alert histogram PNGs |
| `DEDUP_WINDOW_SECONDS` | `1.0` | window for suppressing duplicate copies of one packet |
| `DEDUP_CACHE_SIZE` | `500` | how many recent query keys the dedup cache holds |

## Tuning

The defaults are a starting point, not a calibrated baseline. Real DNS traffic
varies enormously between machines, so calibrate against your own:

1. Run `sudo python main.py sniff` for about a week of normal use.
2. Review what it flagged with `python main.py report`.
3. Mark the noise: `python main.py review <alert_id> --false-positive`.
4. Adjust `ENTROPY_THRESHOLD`, `FREQUENCY_THRESHOLD_PER_MIN` and
   `ALLOWLIST_PROCESSES` based on what actually fired, then repeat.

A process alerts at most once per `BURST_WINDOW_SECONDS`, so an alert marks the
*onset* of a burst rather than its peak. The histogram saved alongside it shows
that process's recent entropy distribution, which is usually the faster way to
tell a tunnel from a chatty CDN client.

## Privileges

Raw capture needs root: `sudo python main.py sniff`. Without it scapy raises a
permission error and the CLI says so.

Process mapping carries the same requirement. `psutil.net_connections()` only
reveals other users' sockets when privileged — on macOS that means root (which
capture already requires), on Linux root or `CAP_NET_ADMIN`. Without it queries
are still captured and scored, but attribute to `unknown`. Short-lived
processes can also exit between the packet and the lookup, which attributes the
same way.

## Data

SQLite at `config.DB_PATH`, two tables. These record shapes are stable:

**`queries`** — `timestamp`, `src_ip`, `src_port`, `pid`, `process_name`,
`domain`, `entropy`, `query_type`

**`alerts`** — `timestamp`, `pid`, `process_name`, `reason`, `entropy`,
`unique_domain_count`, `window_seconds`, `reviewed`, `false_positive`

`data/` is gitignored — the log and histograms are local artifacts. Nothing
prunes them, so a long-running capture grows the DB indefinitely; delete
`data/dns_log.db` to start a fresh baseline.

## Layout

```
config.py              all tunables
main.py                CLI: sniff / report / review / serve
capture/sniffer.py     scapy capture + packet dedup (root)
analysis/entropy.py    Shannon entropy on subdomain labels
mapping/process_map.py UDP port -> PID -> process name
detection/
  rate_limiter.py      per-process sliding window of high-entropy queries
  rules.py             combined entropy + frequency + allowlist rule, cooldown
alerts/notifier.py     alert record, console line, entropy histogram
storage/db.py          SQLite schema and queries
web/
  server.py            Flask JSON API + static page
  static/              index.html, css/, js/
tests/                 manual traffic generators, see below
data/                  gitignored: dns_log.db, histograms/
```

## Tests

`tests/` holds manual traffic generators rather than an automated suite. Run
them in a second terminal while `sudo python main.py sniff` is running:

- `tests/test_entropy.py` — one high-entropy lookup, should log but not alert
- `tests/burst_test.py` — 30 rapid high-entropy lookups against `.invalid`,
  should trip an alert
- `tests/test_db.py` — prints the tables in the SQLite log

## Limitations

- **UDP 53 only.** DNS-over-HTTPS, DNS-over-TLS and TCP DNS are invisible to
  this monitor — a tunnel over DoH will not be seen.
- **Entropy is a heuristic.** Base32/hex-encoded tunnels score high, but so do
  plenty of legitimate CDN, telemetry and cloud hostnames. The frequency
  condition is what makes the combination usable.
- **Registrable-domain handling is naive.** The last two labels are treated as
  the registrable domain, so multi-part suffixes like `co.uk` leave one suffix
  label inside the scored subdomain.
- **Attribution is best-effort.** See [Privileges](#privileges).
- Detection state (cooldowns, burst windows) lives in memory and resets when
  `sniff` restarts.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
