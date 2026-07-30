"""dns-exfil-monitor CLI.

Capture needs raw sockets, so it must be run as root:

    sudo python main.py sniff

Reviewing and the dashboard do not:

    python main.py report --hours 24
    python main.py review 7 --false-positive
    python main.py serve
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
SERVE_HOST = "127.0.0.1"
SERVE_PORT = 5000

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


def _top_domains(high_entropy_queries):
    ranked = sorted(high_entropy_queries, key=lambda q: q["entropy"], reverse=True)
    best = {}
    for query in ranked:
        if query["domain"] not in best:
            best[query["domain"]] = {
                "domain": query["domain"],
                "entropy": query["entropy"],
                "process": _process_label(query["pid"], query["process_name"]),
            }
        if len(best) == TOP_N:
            break
    return list(best.values())


def build_report(hours=HOURS_DEFAULT):
    """Alert/query summary for the last `hours`, shared by report and /api/stats."""
    until = time.time()
    since = until - hours * SECONDS_PER_HOUR
    alerts = db.get_alerts(since, until)
    queries = db.get_queries(since, until)
    high = [q for q in queries if (q["entropy"] or 0) > config.ENTROPY_THRESHOLD]
    reviewed = [a for a in alerts if a["reviewed"]]
    false_positives = sum(1 for a in reviewed if a["false_positive"])
    counts = Counter(_process_label(a["pid"], a["process_name"]) for a in alerts)
    return {
        "hours": hours,
        "since": since,
        "until": until,
        "alert_count": len(alerts),
        "query_count": len(queries),
        "high_entropy_count": len(high),
        "entropy_threshold": config.ENTROPY_THRESHOLD,
        "top_processes": [
            {"process": label, "count": count} for label, count in counts.most_common(TOP_N)
        ],
        "top_domains": _top_domains(high),
        "reviewed_count": len(reviewed),
        "false_positive_count": false_positives,
        "false_positive_rate": false_positives / len(reviewed) if reviewed else None,
        "unreviewed_ids": [a["id"] for a in alerts if not a["reviewed"]],
    }


def cmd_report(args):
    report = build_report(args.hours)
    span = (
        f"{datetime.fromtimestamp(report['since']):%Y-%m-%d %H:%M} to "
        f"{datetime.fromtimestamp(report['until']):%H:%M}"
    )
    print(f"Last {args.hours}h ({span}): {report['alert_count']} alerts")

    if report["top_processes"]:
        print("\nTop alerting processes:")
        for entry in report["top_processes"]:
            print(f"  {entry['count']:5}  {entry['process']}")

    print(
        f"\nTop high-entropy domains (> {report['entropy_threshold']}): "
        f"{report['high_entropy_count']} of {report['query_count']} queries"
    )
    for entry in report["top_domains"]:
        print(f"  {entry['entropy']:.2f}  {entry['domain']}  [{entry['process']}]")

    if report["reviewed_count"]:
        print(
            f"\nReviewed: {report['reviewed_count']}/{report['alert_count']} — "
            f"false positives {report['false_positive_count']}/{report['reviewed_count']} "
            f"({report['false_positive_rate'] * 100:.0f}%)"
        )
    else:
        print(f"\nReviewed: 0/{report['alert_count']} — false-positive rate unknown")

    if report["alert_count"]:
        print("\nUnreviewed alert ids:", report["unreviewed_ids"] or "none")


def cmd_serve(args):
    from web.server import app

    print(
        f"Dashboard on http://{SERVE_HOST}:{SERVE_PORT} — Ctrl-C to stop.",
        file=sys.stderr,
    )
    # Single-threaded: storage.db holds one SQLite connection, bound to its thread.
    app.run(host=SERVE_HOST, port=SERVE_PORT, threaded=False)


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

    serve_parser = sub.add_parser("serve", help="run the localhost dashboard")
    serve_parser.set_defaults(func=cmd_serve)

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
