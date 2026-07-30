"""DNS query capture via scapy.

Raw socket access required: must be run as root (sudo python main.py sniff).
"""

from scapy.all import DNS, IP, UDP, sniff

BPF_FILTER = "udp port 53"


def _qname(question):
    name = question.qname
    if isinstance(name, bytes):
        name = name.decode("utf-8", "replace")
    return name.rstrip(".")


def _qtype(question):
    return question.get_field("qtype").i2repr(question, question.qtype)


def parse_query(packet):
    """Return a query record for a DNS question packet, or None if not one."""
    if DNS not in packet or IP not in packet:
        return None
    dns = packet[DNS]
    if dns.qr != 0 or not dns.qd:
        return None
    question = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
    return {
        "timestamp": float(packet.time),
        "src_ip": packet[IP].src,
        "src_port": packet[UDP].sport,
        "domain": _qname(question),
        "query_type": _qtype(question),
    }


def sniff_queries(callback, iface=None):
    """Sniff UDP 53 and call callback(record) per DNS query. Requires root."""

    def handle(packet):
        record = parse_query(packet)
        if record:
            callback(record)

    sniff(filter=BPF_FILTER, iface=iface, prn=handle, store=False)
