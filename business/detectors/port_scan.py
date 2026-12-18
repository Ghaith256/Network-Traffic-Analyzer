from collections import OrderedDict
from threading import Lock

from config import (
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_SECONDS,
    PORT_SCAN_COOLDOWN_SECONDS,
)
from business.helpers import expire_by_time, expire_by_latest

_lock = Lock()

_windows = OrderedDict()

_cooldowns = OrderedDict()


def _is_syn_only(packet_data: dict) -> bool:
    if packet_data.get("protocol") != "TCP":
        return False

    flags = packet_data.get("tcp_flags")

    if flags is None:
        return False

    if "S" not in flags:
        return False

    if "A" in flags:
        return False

    return True


def check_packet(packet_data: dict):
    if not _is_syn_only(packet_data):
        return None

    src_ip = packet_data.get("src_ip")
    dst_port = packet_data.get("dst_port")

    if src_ip is None or dst_port is None:
        return None

    ts = packet_data["ts"]

    with _lock:
        expire_by_time(_cooldowns, ts, PORT_SCAN_COOLDOWN_SECONDS)
        expire_by_latest(_windows, ts, PORT_SCAN_WINDOW_SECONDS)

        if src_ip in _cooldowns:
            _cooldowns[src_ip] = ts
            _cooldowns.move_to_end(src_ip)
            return None

        if src_ip not in _windows:
            _windows[src_ip] = OrderedDict()

        _windows.move_to_end(src_ip)
        ports = _windows[src_ip]

        ports[dst_port] = ts
        ports.move_to_end(dst_port)
        expire_by_time(ports, ts, PORT_SCAN_WINDOW_SECONDS)

        if len(ports) < PORT_SCAN_THRESHOLD:
            return None

        port_count = len(ports)
        del _windows[src_ip]
        _cooldowns[src_ip] = ts

        return {
            "type": "port_scan",
            "source": src_ip,
            "time": ts,
            "detail": (
                f"{port_count} distinct ports within "
                f"{PORT_SCAN_WINDOW_SECONDS:g} s"
            ),
        }


def reset():
    with _lock:
        _windows.clear()
        _cooldowns.clear()
