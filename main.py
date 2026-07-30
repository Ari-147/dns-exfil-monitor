"""dns-exfil-monitor CLI.

Capture needs raw sockets, so it must be run as root:

    sudo python main.py sniff

Reviewing does not:

    python main.py report --hours 24
    python main.py review 7 --false-positive
"""

import argparse
import sys
import time
from collections import Counter
from datetime import datetime

import config
from alerts.notifier import trigger_alert
from analysis.entropy import subdomain_entropy
from capture.sniffer import sniff_queries
from detection.rate_limiter import BurstTracker
from detection.rules import evaluate_query, mark_alerted, query_frequency
from mapping.process_map import UNKNOWN, lookup_port
from storage import db

TOP_N = 10
HOURS_DEFAULT = 24
SECONDS_PER_HOUR = 3600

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
    tracker.record(record)
    record["unique_domain_count"] = tracker.unique_domain_count(record)
    recent = db.get_recent_by_pid(record["pid"])
    if evaluate_query(record, recent):
        record["frequency_per_min"] = query_frequency(record, recent)
        mark_alerted(record)
        trigger_alert(record)


def cmd_sniff(args):
    print("Sniffing UDP 53 — Ctrl-C to stop.", file=sys.stderr)
    try:
        sniff_queries(handle_query, iface=args.iface)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("Raw capture needs root. Try: sudo python main.py sniff")


def _process_label(pid, process_name):
    return f"{process_name} (pid {pid if pid is not None else UNKNOWN})"


def _print_false_positive_rate(alerts):
    reviewed = [alert for alert in alerts if alert["reviewed"]]
    if not reviewed:
        print(f"\nReviewed: 0/{len(alerts)} — false-positive rate unknown")
        return
    false_positives = sum(1 for alert in reviewed if alert["false_positive"])
    rate = false_positives / len(reviewed) * 100
    print(
        f"\nReviewed: {len(reviewed)}/{len(alerts)} — "
        f"false positives {false_positives}/{len(reviewed)} ({rate:.0f}%)"
    )


def cmd_report(args):
    until = time.time()
    since = until - args.hours * SECONDS_PER_HOUR
    span = f"{datetime.fromtimestamp(since):%Y-%m-%d %H:%M} to {datetime.fromtimestamp(until):%H:%M}"
    alerts = db.get_alerts(since, until)
    print(f"Last {args.hours}h ({span}): {len(alerts)} alerts")

    if alerts:
        print("\nTop alerting processes:")
        counts = Counter(_process_label(a["pid"], a["process_name"]) for a in alerts)
        for label, count in counts.most_common(TOP_N):
            print(f"  {count:5}  {label}")

    queries = db.get_queries(since, until)
    high = [q for q in queries if (q["entropy"] or 0) > config.ENTROPY_THRESHOLD]
    print(
        f"\nTop high-entropy domains (> {config.ENTROPY_THRESHOLD}): "
        f"{len(high)} of {len(queries)} queries"
    )
    worst = sorted(high, key=lambda q: q["entropy"], reverse=True)
    seen = set()
    for query in worst:
        if query["domain"] in seen:
            continue
        seen.add(query["domain"])
        print(f"  {query['entropy']:.2f}  {query['domain']}  [{_process_label(query['pid'], query['process_name'])}]")
        if len(seen) == TOP_N:
            break

    _print_false_positive_rate(alerts)
    if alerts:
        print("\nUnreviewed alert ids:", [a["id"] for a in alerts if not a["reviewed"]] or "none")


def cmd_review(args):
    if db.mark_reviewed(args.alert_id, args.false_positive):
        label = "false positive" if args.false_positive else "true positive"
        print(f"Alert {args.alert_id} marked reviewed ({label}).")
    else:
        sys.exit(f"No alert with id {args.alert_id}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sniff_parser = sub.add_parser("sniff", help="print DNS queries live (root)")
    sniff_parser.add_argument("--iface", help="interface to capture on")
    sniff_parser.set_defaults(func=cmd_sniff)

    report_parser = sub.add_parser("report", help="summarize alerts for tuning")
    report_parser.add_argument(
        "--hours", type=float, default=HOURS_DEFAULT, help="lookback window"
    )
    report_parser.set_defaults(func=cmd_report)

    review_parser = sub.add_parser("review", help="mark an alert reviewed")
    review_parser.add_argument("alert_id", type=int)
    review_parser.add_argument(
        "--false-positive", action="store_true", help="mark it a false positive"
    )
    review_parser.set_defaults(func=cmd_review)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
