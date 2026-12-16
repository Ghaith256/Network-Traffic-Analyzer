from collections import OrderedDict
from threading import Lock

from config import (
    SYN_FLOOD_THRESHOLD,
    SYN_FLOOD_WINDOW_SECONDS,
    SYN_FLOOD_COOLDOWN_SECONDS
)

_lock = Lock()
_pending = OrderedDict()
_cooldowns = OrderedDict()


def _expire(entries, now, max_age, get_time):
    while entries:
        oldest = next(iter(entries.values()))
        if now - get_time(oldest) <= max_age:
            break
        entries.popitem(last=False)

def _build_alert(sources, dst_ip, dst_port, ts):
    total = len(sources)
    
    ip_counts = {}

    for src_ip, src_port in sources:
        if src_ip in ip_counts:
            ip_counts[src_ip] += 1
        else:
            ip_counts[src_ip] = 1

    top_ip = None
    top_count = 0

    for ip, count in ip_counts.items():
        if count > top_count:
            top_ip = ip
            top_count = count


    return {
        "type": "syn_flood",
        "source": top_ip,
        "time": ts,
        "detail": (
            f"{total} unanswered SYNs to port {dst_port} on {dst_ip} "
            f"within {SYN_FLOOD_WINDOW_SECONDS:g} s, "
            f"top sender {top_ip} ({top_count / total:.0%})"
        )
    }

def check_packet(packet_data: dict):
    if packet_data.get("protocol") != "TCP":
        return None

    flags = packet_data.get("tcp_flags") or ""
    src_ip = packet_data.get("src_ip")
    src_port = packet_data.get("src_port")
    dst_ip = packet_data.get("dst_ip")
    dst_port = packet_data.get("dst_port")

    if None in (src_ip, src_port, dst_ip, dst_port):
        return None

    is_syn = "S" in flags and "A" not in flags
    is_ack = "A" in flags and "S" not in flags

    if not is_syn and not is_ack:
        return None

    ts = packet_data["ts"]
    target = (dst_ip, dst_port)
    client = (src_ip, src_port)

    with _lock:
        _expire(_cooldowns, ts, SYN_FLOOD_COOLDOWN_SECONDS, lambda t: t)
        _expire(
            _pending,
            ts,
            SYN_FLOOD_WINDOW_SECONDS,
            lambda sources: next(reversed(sources.values()))
        )

        if is_ack:
            sources = _pending.get(target)

            if sources is not None:
                sources.pop(client, None)

                if not sources:
                    del _pending[target]

            return None

        sources = _pending.setdefault(target, OrderedDict())
        _pending.move_to_end(target)

        sources[client] = ts
        sources.move_to_end(client)
        _expire(sources, ts, SYN_FLOOD_WINDOW_SECONDS, lambda t: t)

        if len(sources) < SYN_FLOOD_THRESHOLD:
            return None

        alert = _build_alert(sources, dst_ip, dst_port, ts)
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