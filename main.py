"""dns-exfil-monitor CLI.

Capture needs raw sockets, so it must be run as root:

    sudo python main.py sniff
"""

import argparse
import sys

from alerts.notifier import trigger_alert
from analysis.entropy import subdomain_entropy
from capture.sniffer import sniff_queries
from detection.rate_limiter import BurstTracker
from mapping.process_map import UNKNOWN, lookup_port
from storage import db

tracker = BurstTracker()


def handle_query(record):
    record["entropy"] = subdomain_entropy(record["domain"])
    record["pid"], record["process_name"] = lookup_port(record["src_port"])
    db.log_query(record)
    pid = record["pid"] if record["pid"] is not None else UNKNOWN
    print(
        f"Process {record['process_name']} (pid {pid}) queried "
        f"{record['domain']} (entropy {record['entropy']:.2f})",
        flush=True,
    )
    if tracker.record(record):
        record["unique_domain_count"] = tracker.unique_domain_count(record)
        trigger_alert(record)


def cmd_sniff(args):
    print("Sniffing UDP 53 — Ctrl-C to stop.", file=sys.stderr)
    try:
        sniff_queries(handle_query, iface=args.iface)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("Raw capture needs root. Try: sudo python main.py sniff")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sniff_parser = sub.add_parser("sniff", help="print DNS queries live (root)")
    sniff_parser.add_argument("--iface", help="interface to capture on")
    sniff_parser.set_defaults(func=cmd_sniff)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
