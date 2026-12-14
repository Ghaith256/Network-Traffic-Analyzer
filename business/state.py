# business/state.py

from collections import deque
from threading import Lock
from business.flows import FlowTable
from config import RECENT_PACKETS_LIMIT, FLOW_IDLE_TIMEOUT, MAX_FLOWS, MAX_ALERTS

_lock = Lock()

total_packets = 0
total_bytes = 0
tcp_packets = 0
non_tcp_packets = 0

recent_packets = deque(maxlen=RECENT_PACKETS_LIMIT)
flow_table = FlowTable(FLOW_IDLE_TIMEOUT, MAX_FLOWS)

alerts = deque(maxlen=MAX_ALERTS)

sniffer_running = False
sniffer_error = None


def add_packet(packet_data: dict):
    """Safely update shared packet counters and buffer."""
    global total_packets, total_bytes, tcp_packets, non_tcp_packets

    with _lock:
        total_packets += 1
        total_bytes += packet_data["packet_size"]

        if packet_data.get("protocol") == "TCP":
            tcp_packets += 1
        else:
            non_tcp_packets += 1

        recent_packets.append(packet_data.copy())
        flow_table.update(packet_data)

def add_alert(alert: dict):
    with _lock:
        alerts.append(alert.copy())


def set_sniffer_status(running: bool, error=None):
    """Update sniffer status safely."""
    global sniffer_running, sniffer_error

    with _lock:
        sniffer_running = running
        sniffer_error = error


def get_flows(limit: int):
    """Return (active_flow_count, newest flows)."""
    with _lock:
        return flow_table.snapshot(limit)


def get_snapshot() -> dict:
    """Return a safe copy of the current shared state."""
    with _lock:
        return {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "tcp_packets": tcp_packets,
            "non_tcp_packets": non_tcp_packets,
            "sniffer_running": sniffer_running,
            "sniffer_error": sniffer_error,
            "recent_packets": [packet.copy() for packet in recent_packets],
        }
