"""dns-exfil-monitor CLI.

Capture needs raw sockets, so it must be run as root:

    sudo python main.py sniff
"""

import argparse
import sys
from datetime import datetime

from analysis.entropy import subdomain_entropy
from capture.sniffer import sniff_queries
from storage import db


def handle_query(record):
    record["entropy"] = subdomain_entropy(record["domain"])
    db.log_query(record)
    stamp = datetime.fromtimestamp(record["timestamp"]).strftime("%H:%M:%S")
    print(
        f"{stamp}  {record['src_ip']}:{record['src_port']:<5}  "
        f"{record['query_type']:<5}  {record['domain']} "
        f"(entropy: {record['entropy']:.2f})",
        flush=True,
    )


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
