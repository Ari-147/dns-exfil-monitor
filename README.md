# dns-exfil-monitor

Requires sudo to run capture. Only monitor traffic on machines/networks you own.

Process mapping has the same privilege requirement: on macOS, seeing other
processes' sockets may require running as root (already required for capture);
on Linux this may need root or CAP_NET_ADMIN. Without it, queries are still
captured but attribute to "unknown".

## Tuning

Run `sudo python main.py sniff` for about a week against your own real traffic.
Review what it flags with `python main.py report`, mark false positives with
`python main.py review <alert_id> --false-positive`, and tune
ENTROPY_THRESHOLD, FREQUENCY_THRESHOLD_PER_MIN and ALLOWLIST_PROCESSES in
config.py based on what you actually see — the defaults are a starting point,
not a calibrated baseline.

A process alerts at most once per BURST_WINDOW_SECONDS, so an alert records the
onset of a burst rather than its peak; the entropy histogram saved alongside it
(data/histograms/<timestamp_ms>_<pid>.png) shows that process's recent scores.
