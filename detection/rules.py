"""Combined alert rule: high entropy AND high query rate AND not allowlisted."""

import config

FREQUENCY_WINDOW_SECONDS = 60


def query_frequency(record, recent_queries):
    """Count of the process's queries in the minute ending at record."""
    cutoff = record["timestamp"] - FREQUENCY_WINDOW_SECONDS
    return sum(1 for query in recent_queries if query["timestamp"] >= cutoff)


def evaluate_query(record, recent_queries_for_process):
    """True when the query trips entropy, frequency and allowlist rules."""
    if record["process_name"] in config.ALLOWLIST_PROCESSES:
        return False
    entropy = record.get("entropy")
    if entropy is None or entropy <= config.ENTROPY_THRESHOLD:
        return False
    frequency = query_frequency(record, recent_queries_for_process)
    return frequency > config.FREQUENCY_THRESHOLD_PER_MIN
