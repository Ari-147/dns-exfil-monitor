"""Sliding-window tracking of high-entropy DNS queries per process."""

from collections import defaultdict, deque

import config


def _key(query):
    return query["pid"], query["process_name"]


class BurstTracker:
    """Per-(pid, process_name) sliding window of high-entropy queries."""

    def __init__(
        self,
        window_seconds=config.BURST_WINDOW_SECONDS,
        entropy_threshold=config.ENTROPY_THRESHOLD,
    ):
        self.window_seconds = window_seconds
        self.entropy_threshold = entropy_threshold
        self._windows = defaultdict(deque)

    def record(self, query):
        """Track a high-entropy query; True if tracked, False if ignored."""
        entropy = query.get("entropy")
        if entropy is None or entropy <= self.entropy_threshold:
            return False
        window = self._windows[_key(query)]
        window.append((query["timestamp"], query["domain"]))
        self._trim(window, query["timestamp"])
        return True

    def unique_domain_count(self, query):
        """Unique high-entropy domains for this query's process in the window."""
        window = self._windows[_key(query)]
        self._trim(window, query["timestamp"])
        return len({domain for _, domain in window})

    def _trim(self, window, now):
        cutoff = now - self.window_seconds
        while window and window[0][0] < cutoff:
            window.popleft()
