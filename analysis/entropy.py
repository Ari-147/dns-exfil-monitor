"""Shannon entropy scoring of DNS subdomain labels."""

from collections import Counter
from math import log2

REGISTRABLE_LABELS = 2


def shannon_entropy(label):
    """Shannon entropy (bits/char) over the characters of label."""
    if not label:
        return 0.0
    counts = Counter(label)
    total = len(label)
    bits = -sum((n / total) * log2(n / total) for n in counts.values())
    return bits if bits else 0.0


def subdomain_labels(domain):
    """Labels left of the registrable domain, e.g. a.b.example.com -> [a, b]."""
    labels = domain.strip().strip(".").split(".")
    return labels[:-REGISTRABLE_LABELS] if len(labels) > REGISTRABLE_LABELS else []


def subdomain_entropy(domain):
    """Entropy of the subdomain part only; 0.0 when there is no subdomain."""
    return shannon_entropy("".join(subdomain_labels(domain)))
