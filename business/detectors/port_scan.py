from collections import OrderedDict
from threading import Lock

from config import (
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_SECONDS,
    PORT_SCAN_COOLDOWN_SECONDS
)

_lock = Lock()
_windows = OrderedDict()
_cooldowns = OrderedDict()


def _is_syn_only(packet_data: dict) -> bool:
    flags = packet_data.get("tcp_flags") or ""
    return (
        packet_data.get("protocol") == "TCP"
        and "S" in flags
        and "A" not in flags
    )


def _expire(entries, now, max_age, get_time):
    while entries:
        oldest = next(iter(entries.values()))
        if now - get_time(oldest) <= max_age:
            break
        entries.popitem(last=False)


def check_packet(packet_data: dict):
    if not _is_syn_only(packet_data):
        return None

    src_ip = packet_data.get("src_ip")
    dst_port = packet_data.get("dst_port")

    if src_ip is None or dst_port is None:
        return None

    ts = packet_data["ts"]

    with _lock:
        _expire(_cooldowns, ts, PORT_SCAN_COOLDOWN_SECONDS, lambda t: t)
        _expire(
            _windows,
            ts,
            PORT_SCAN_WINDOW_SECONDS,
            lambda ports: next(reversed(ports.values()))
        )

        if src_ip in _cooldowns:
            _cooldowns[src_ip] = ts
            _cooldowns.move_to_end(src_ip)
            return None

        ports = _windows.setdefault(src_ip, OrderedDict())
        _windows.move_to_end(src_ip)

        ports[dst_port] = ts
        ports.move_to_end(dst_port)
        _expire(ports, ts, PORT_SCAN_WINDOW_SECONDS, lambda t: t)

        if len(ports) < PORT_SCAN_THRESHOLD:
            return None

        del _windows[src_ip]
        _cooldowns[src_ip] = ts

        return {
            "type": "port_scan",
            "source": src_ip,
            "time": ts,
            "detail": (
                f"{len(ports)} distinct ports within "
                f"{PORT_SCAN_WINDOW_SECONDS:g} s"
            )
        }


def reset():
    with _lock:
        _windows.clear()
        _cooldowns.clear()
