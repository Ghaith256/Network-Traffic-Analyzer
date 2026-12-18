from collections import OrderedDict
from threading import Lock

from config import (
    SYN_FLOOD_THRESHOLD,
    SYN_FLOOD_WINDOW_SECONDS,
    SYN_FLOOD_COOLDOWN_SECONDS,
)
from business.helpers import expire_by_time, expire_by_latest

_lock = Lock()

_pending = OrderedDict()

_cooldowns = OrderedDict()


def _build_alert(clients, dst_ip, dst_port, ts):
    total = len(clients)

    ip_counts = {}

    for client in clients:
        src_ip = client[0]

        if src_ip in ip_counts:
            ip_counts[src_ip] += 1
        else:
            ip_counts[src_ip] = 1

    top_ip = None
    top_count = 0

    for ip in ip_counts:
        if ip_counts[ip] > top_count:
            top_ip = ip
            top_count = ip_counts[ip]

    percent = round(top_count * 100 / total)

    return {
        "type": "syn_flood",
        "source": top_ip,
        "time": ts,
        "detail": (
            f"{total} unanswered SYNs to port {dst_port} on {dst_ip} "
            f"within {SYN_FLOOD_WINDOW_SECONDS:g} s, "
            f"top sender {top_ip} ({percent}%)"
        ),
    }


def check_packet(packet_data: dict):
    if packet_data.get("protocol") != "TCP":
        return None

    flags = packet_data.get("tcp_flags")
    src_ip = packet_data.get("src_ip")
    src_port = packet_data.get("src_port")
    dst_ip = packet_data.get("dst_ip")
    dst_port = packet_data.get("dst_port")

    if flags is None:
        flags = ""

    if src_ip is None or src_port is None:
        return None

    if dst_ip is None or dst_port is None:
        return None

    is_syn = "S" in flags and "A" not in flags
    is_ack = "A" in flags and "S" not in flags

    if not is_syn and not is_ack:
        return None

    ts = packet_data["ts"]
    target = (dst_ip, dst_port)
    client = (src_ip, src_port)

    with _lock:
        expire_by_time(_cooldowns, ts, SYN_FLOOD_COOLDOWN_SECONDS)
        expire_by_latest(_pending, ts, SYN_FLOOD_WINDOW_SECONDS)

        if is_ack:
            if target in _pending:
                clients = _pending[target]

                if client in clients:
                    del clients[client]

                if len(clients) == 0:
                    del _pending[target]

            return None

        if target not in _pending:
            _pending[target] = OrderedDict()

        _pending.move_to_end(target)
        clients = _pending[target]

        clients[client] = ts
        clients.move_to_end(client)
        expire_by_time(clients, ts, SYN_FLOOD_WINDOW_SECONDS)

        if len(clients) < SYN_FLOOD_THRESHOLD:
            return None

        alert = _build_alert(clients, dst_ip, dst_port, ts)
        del _pending[target]

        already_alerted = target in _cooldowns
        _cooldowns[target] = ts
        _cooldowns.move_to_end(target)

        if already_alerted:
            return None

        return alert


def reset():
    with _lock:
        _pending.clear()
        _cooldowns.clear()
