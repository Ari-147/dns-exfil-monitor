"""Burst alerts: console, alerts table, and an entropy histogram per alert."""

import sys
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

import config
from storage import db

REASON = (
    "entropy {entropy:.2f} > {threshold}, {frequency} queries/min, "
    "{count} unique high-entropy domains in {window}s"
)


def histogram_name(pid, timestamp):
    """Histogram filename for a pid at a timestamp, to millisecond precision."""
    stamp = datetime.fromtimestamp(timestamp).strftime("%Y%m%d-%H%M%S-%f")[:-3]
    return f"{stamp}_{pid}.png"


def save_histogram(pid, timestamp):
    """Save a histogram of the pid's recent entropy scores; path or None."""
    scores = [
        row["entropy"]
        for row in db.get_recent_by_pid(pid)
        if row["entropy"] is not None
    ]
    if not scores:
        return None
    path = Path(config.HISTOGRAM_DIR) / histogram_name(pid, timestamp)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure, axes = plt.subplots()
    axes.hist(scores, bins="auto")
    axes.set_xlabel("subdomain entropy (bits/char)")
    axes.set_ylabel("queries")
    axes.set_title(f"pid {pid} recent entropy")
    figure.savefig(path)
    plt.close(figure)
    return path


def trigger_alert(record):
    """Log an alert for record: console, alerts table, entropy histogram.

    The decision to alert belongs to detection.rules; this only reports it.
    """
    count = record.get("unique_domain_count") or 0
    alert = {
        "timestamp": record["timestamp"],
        "pid": record["pid"],
        "process_name": record["process_name"],
        "reason": REASON.format(
            entropy=record["entropy"],
            threshold=config.ENTROPY_THRESHOLD,
            frequency=record.get("frequency_per_min", 0),
            count=count,
            window=config.BURST_WINDOW_SECONDS,
        ),
        "entropy": record["entropy"],
        "unique_domain_count": count,
        "window_seconds": config.BURST_WINDOW_SECONDS,
    }
    db.log_alert(alert)
    print(
        f"ALERT {alert['process_name']} (pid {alert['pid']}): {alert['reason']}",
        file=sys.stderr,
        flush=True,
    )
    path = save_histogram(record["pid"], record["timestamp"])
    if path:
        print(f"  histogram: {path}", file=sys.stderr, flush=True)
    return True
