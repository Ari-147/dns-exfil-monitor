# dns-exfil-monitor

Requires sudo to run capture. Only monitor traffic on machines/networks you own.

Process mapping has the same privilege requirement: on macOS, seeing other
processes' sockets may require running as root (already required for capture);
on Linux this may need root or CAP_NET_ADMIN. Without it, queries are still
captured but attribute to "unknown".
