"""SQLite logging of DNS queries at config.DB_PATH."""

import sqlite3
from pathlib import Path

import config

_SCHEMA = """
CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY,
    timestamp REAL NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    pid INTEGER,
    process_name TEXT,
    domain TEXT NOT NULL,
    entropy REAL,
    query_type TEXT
);
CREATE INDEX IF NOT EXISTS idx_queries_src_ip ON queries (src_ip, id DESC);
CREATE INDEX IF NOT EXISTS idx_queries_pid ON queries (pid, id DESC);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    timestamp REAL NOT NULL,
    pid INTEGER,
    process_name TEXT,
    reason TEXT,
    entropy REAL,
    unique_domain_count INTEGER,
    window_seconds REAL,
    reviewed INTEGER NOT NULL DEFAULT 0,
    false_positive INTEGER NOT NULL DEFAULT 0
);
"""

_INSERT = """
INSERT INTO queries
    (timestamp, src_ip, src_port, pid, process_name, domain, entropy, query_type)
VALUES
    (:timestamp, :src_ip, :src_port, :pid, :process_name, :domain, :entropy,
     :query_type)
"""

_FIELDS = {
    "timestamp": None,
    "src_ip": None,
    "src_port": None,
    "pid": None,
    "process_name": None,
    "domain": None,
    "entropy": None,
    "query_type": None,
}

_INSERT_ALERT = """
INSERT INTO alerts
    (timestamp, pid, process_name, reason, entropy, unique_domain_count,
     window_seconds, reviewed, false_positive)
VALUES
    (:timestamp, :pid, :process_name, :reason, :entropy, :unique_domain_count,
     :window_seconds, :reviewed, :false_positive)
"""

_ALERT_FIELDS = {
    "timestamp": None,
    "pid": None,
    "process_name": None,
    "reason": None,
    "entropy": None,
    "unique_domain_count": None,
    "window_seconds": None,
    "reviewed": 0,
    "false_positive": 0,
}

ALERT_FILTERS = {
    "all": "",
    "unreviewed": " WHERE reviewed = 0",
    "false_positive": " WHERE false_positive = 1",
}

_conn = None


def connect():
    """Open (once) the SQLite connection, creating the file and schema."""
    global _conn
    if _conn is None:
        Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(config.DB_PATH)
        _conn.row_factory = sqlite3.Row
        _conn.executescript(_SCHEMA)
    return _conn


def log_query(record):
    """Insert a DNS Query record; fields absent from record are stored NULL."""
    conn = connect()
    conn.execute(_INSERT, {**_FIELDS, **record})
    conn.commit()


def log_alert(alert):
    """Insert an Alert record; reviewed/false_positive default to 0."""
    conn = connect()
    conn.execute(_INSERT_ALERT, {**_ALERT_FIELDS, **alert})
    conn.commit()


def get_recent(source_ip, limit=config.RING_BUFFER_SIZE):
    """Up to limit most recent queries for source_ip, newest first."""
    rows = connect().execute(
        "SELECT * FROM queries WHERE src_ip = ? ORDER BY id DESC LIMIT ?",
        (source_ip, limit),
    )
    return [dict(row) for row in rows]


def get_recent_by_pid(pid, limit=config.RING_BUFFER_SIZE):
    """Up to limit most recent queries for a pid, newest first.

    Uses IS so an unattributed pid (None) matches the NULL rows as one group.
    """
    rows = connect().execute(
        "SELECT * FROM queries WHERE pid IS ? ORDER BY id DESC LIMIT ?",
        (pid, limit),
    )
    return [dict(row) for row in rows]


def get_latest(limit=config.RING_BUFFER_SIZE):
    """Up to limit most recent queries from any source, newest first."""
    rows = connect().execute(
        "SELECT * FROM queries ORDER BY id DESC LIMIT ?", (limit,)
    )
    return [dict(row) for row in rows]


def get_alerts_by_status(status="all"):
    """Alerts matching a name from ALERT_FILTERS, newest first."""
    rows = connect().execute(
        f"SELECT * FROM alerts{ALERT_FILTERS[status]} ORDER BY id DESC"
    )
    return [dict(row) for row in rows]


def get_alerts(since, until):
    """Alerts with since <= timestamp <= until, oldest first."""
    rows = connect().execute(
        "SELECT * FROM alerts WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp",
        (since, until),
    )
    return [dict(row) for row in rows]


def get_queries(since, until):
    """Queries with since <= timestamp <= until, oldest first."""
    rows = connect().execute(
        "SELECT * FROM queries WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp",
        (since, until),
    )
    return [dict(row) for row in rows]


def mark_reviewed(alert_id, false_positive):
    """Flag an alert reviewed; True if that alert exists."""
    conn = connect()
    cursor = conn.execute(
        "UPDATE alerts SET reviewed = 1, false_positive = ? WHERE id = ?",
        (int(bool(false_positive)), alert_id),
    )
    conn.commit()
    return cursor.rowcount > 0
