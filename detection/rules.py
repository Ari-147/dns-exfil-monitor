"""Combined alert rule: high entropy AND high query rate AND not allowlisted."""

import config

FREQUENCY_WINDOW_SECONDS = 60

_last_alert = {}


def _process_key(record):
    return record["pid"], record["process_name"]


def query_frequency(record, recent_queries):
    """Count of the process's queries in the minute ending at record."""
    cutoff = record["timestamp"] - FREQUENCY_WINDOW_SECONDS
    return sum(1 for query in recent_queries if query["timestamp"] >= cutoff)


def in_cooldown(record):
    """True if this process alerted within the last config.BURST_WINDOW_SECONDS."""
    last = _last_alert.get(_process_key(record))
    return last is not None and record["timestamp"] - last < config.BURST_WINDOW_SECONDS


def mark_alerted(record):
    """Start this process's cooldown at the record's timestamp."""
    _last_alert[_process_key(record)] = record["timestamp"]


def evaluate_query(record, recent_queries_for_process):
    """True when the query trips entropy, frequency and allowlist rules.

    Suppressed while the process is in cooldown from a recent alert.
    """
    if record["process_name"] in config.ALLOWLIST_PROCESSES:
        return False
    if in_cooldown(record):
        return False
    entropy = record.get("entropy")
    if entropy is None or entropy <= config.ENTROPY_THRESHOLD:
        return False
    frequency = query_frequency(record, recent_queries_for_process)
    return frequency > config.FREQUENCY_THRESHOLD_PER_MIN
