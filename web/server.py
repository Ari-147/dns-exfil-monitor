"""Flask dashboard: JSON API over the query log, plus static/index.html.

Reads and writes SQLite only, never raw sockets, so this needs no sudo.
Localhost single-user: no auth. Run it with `python main.py serve`.
"""

from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

import config
from alerts.notifier import histogram_name
from main import build_report
from storage import db

QUERY_LIMIT_DEFAULT = 50
STATS_HOURS_DEFAULT = 24

app = Flask(__name__, static_folder="static")


def _histogram_for(alert):
    """Histogram filename saved for this alert, or None if there is no file."""
    name = histogram_name(alert["pid"], alert["timestamp"])
    return name if (Path(config.HISTOGRAM_DIR) / name).is_file() else None


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/queries")
def api_queries():
    limit = request.args.get("limit", QUERY_LIMIT_DEFAULT, type=int)
    return jsonify(db.get_latest(limit))


@app.get("/api/alerts")
def api_alerts():
    status = request.args.get("filter", "all")
    if status not in db.ALERT_FILTERS:
        return jsonify({"error": f"unknown filter: {status}"}), 400
    alerts = db.get_alerts_by_status(status)
    for alert in alerts:
        alert["histogram"] = _histogram_for(alert)
    return jsonify(alerts)


@app.post("/api/alerts/<int:alert_id>/review")
def api_review(alert_id):
    body = request.get_json(silent=True) or {}
    false_positive = bool(body.get("false_positive"))
    if not db.mark_reviewed(alert_id, false_positive):
        return jsonify({"error": f"no alert with id {alert_id}"}), 404
    return jsonify({"id": alert_id, "reviewed": True, "false_positive": false_positive})


@app.get("/api/stats")
def api_stats():
    hours = request.args.get("hours", STATS_HOURS_DEFAULT, type=float)
    return jsonify(build_report(hours))


@app.get("/api/histograms/<path:filename>")
def api_histogram(filename):
    return send_from_directory(Path(config.HISTOGRAM_DIR).resolve(), filename)
