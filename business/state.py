from collections import Counter, deque
from threading import Lock
from config import (
    RECENT_PACKETS_LIMIT,
    ALERTS_LIMIT,
    FLOW_IDLE_TIMEOUT_SECONDS,
    MAX_FLOWS,
    MAX_PENDING_PACKETS,
    MAX_PENDING_FLOWS,
)
from business import flows

_lock = Lock()

total_packets = 0
total_bytes = 0
tcp_packets = 0
non_tcp_packets = 0

recent_packets = deque(maxlen=RECENT_PACKETS_LIMIT)
flow_table = flows.create_table(
    FLOW_IDLE_TIMEOUT_SECONDS,
    MAX_FLOWS,
    MAX_PENDING_FLOWS,
)

pending_packets = []
pending_alerts = []

sniffer_running = False
sniffer_error = None

baseline = None
source_counts = Counter()
alerts = deque(maxlen=ALERTS_LIMIT)


def add_packet(packet_data: dict):
    global total_packets, total_bytes, tcp_packets, non_tcp_packets

    with _lock:
        total_packets += 1
        total_bytes += packet_data["packet_size"]

        if packet_data.get("protocol") == "TCP":
            tcp_packets += 1
        else:
            non_tcp_packets += 1

        stored_packet = packet_data.copy()
        recent_packets.append(stored_packet)

        if len(pending_packets) < MAX_PENDING_PACKETS:
            pending_packets.append(stored_packet)

        flows.update_flow(flow_table, packet_data)

        if packet_data.get("src_ip"):
            source_counts[packet_data["src_ip"]] += 1


def set_sniffer_status(running: bool, error=None):
    global sniffer_running, sniffer_error

    with _lock:
        sniffer_running = running
        sniffer_error = error


def get_snapshot() -> dict:
    with _lock:
        return {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "tcp_packets": tcp_packets,
            "non_tcp_packets": non_tcp_packets,
            "sniffer_running": sniffer_running,
            "sniffer_error": sniffer_error,
        }


def get_recent_packets(limit: int) -> list:
    with _lock:
        return [packet.copy() for packet in list(recent_packets)[-limit:]]


def get_flows(limit: int) -> tuple:
    with _lock:
        return flows.get_snapshot(flow_table, limit)


def take_traffic_sample():
    with _lock:
        top_sources = source_counts.most_common(1)
        source_counts.clear()
        top_source = top_sources[0] if top_sources else None
        return total_packets, sniffer_running, top_source


def set_baseline(value: dict):
    global baseline

    with _lock:
        baseline = value.copy()


def add_alert(alert: dict):
    with _lock:
        alerts.append(alert.copy())
        pending_alerts.append(alert.copy())


def get_alerts(limit: int) -> list:
    with _lock:
        result = []

        for alert in reversed(alerts):
            if len(result) >= limit:
                break

            result.append(alert.copy())

        return result


def load_alerts(saved_alerts: list):
    with _lock:
        for alert in reversed(saved_alerts):
            alerts.append(alert.copy())


def take_pending_packets() -> list:
    global pending_packets

    with _lock:
        items = pending_packets
        pending_packets = []
        return items


def take_pending_alerts() -> list:
    global pending_alerts

    with _lock:
        items = pending_alerts
        pending_alerts = []
        return items


def take_expired_flows() -> list:
    with _lock:
        return flows.take_expired(flow_table)


def take_all_flows() -> list:
    with _lock:
        return flows.take_all(flow_table)