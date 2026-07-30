"""Map a UDP local port to the process that owns it.

psutil.net_connections() only reveals sockets owned by other users when
privileged: run as root (already required for capture). On Linux this may
need root or CAP_NET_ADMIN.
"""

import psutil

UNKNOWN = "unknown"


def udp_port_pids():
    """Current {local_port: pid} for UDP sockets that report an owning pid."""
    return {
        conn.laddr.port: conn.pid
        for conn in psutil.net_connections(kind="udp")
        if conn.pid and conn.laddr
    }


def process_name(pid):
    """Process name for pid, or UNKNOWN if it exited or is not readable."""
    try:
        return psutil.Process(pid).name()
    except (psutil.Error, OSError):
        return UNKNOWN


def lookup_port(port):
    """(pid, process_name) owning a UDP port; (None, UNKNOWN) if not found."""
    try:
        pid = udp_port_pids().get(port)
    except (psutil.Error, OSError):
        return None, UNKNOWN
    if pid is None:
        return None, UNKNOWN
    return pid, process_name(pid)
