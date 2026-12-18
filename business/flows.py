from collections import OrderedDict

from business.helpers import get_first_key

TCP_FLAG_ORDER = "FSRPAUEC"


def create_table(idle_timeout, max_flows, max_expired):
    return {
        "idle_timeout": idle_timeout,
        "max_flows": max_flows,
        "max_expired": max_expired,
        "flows": OrderedDict(),
        "expired": [],
    }


def flow_to_dict(key, flow):
    src_ip, dst_ip, src_port, dst_port, protocol = key

    flags = ""

    for flag in TCP_FLAG_ORDER:
        if flag in flow["flags"]:
            flags += flag

    tcp_flags = None

    if protocol == "TCP":
        tcp_flags = flags

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_count": flow["packet_count"],
        "byte_count": flow["byte_count"],
        "start_time": flow["start_time"],
        "last_time": flow["last_time"],
        "duration": round(flow["last_time"] - flow["start_time"], 6),
        "tcp_flags": tcp_flags,
    }


def remember_expired(table, key, flow):
    if len(table["expired"]) >= table["max_expired"]:
        return

    table["expired"].append(flow_to_dict(key, flow))


def expire_flows(table, now):
    flow_map = table["flows"]

    while len(flow_map) > 0:
        oldest_key = get_first_key(flow_map)
        oldest_flow = flow_map[oldest_key]

        if now - oldest_flow["seen_at"] < table["idle_timeout"]:
            break

        flow_map.popitem(last=False)
        remember_expired(table, oldest_key, oldest_flow)


def update_flow(table, packet, now):
    if packet["src_ip"] is None or packet["dst_ip"] is None:
        return

    expire_flows(table, now)

    flow_map = table["flows"]

    key = (
        packet["src_ip"],
        packet["dst_ip"],
        packet["src_port"],
        packet["dst_port"],
        packet["protocol"],
    )
    ts = packet["ts"]

    if key not in flow_map:
        if len(flow_map) >= table["max_flows"]:
            evicted_key = get_first_key(flow_map)
            evicted_flow = flow_map.pop(evicted_key)
            remember_expired(table, evicted_key, evicted_flow)

        flow_map[key] = {
            "packet_count": 0,
            "byte_count": 0,
            "start_time": ts,
            "last_time": ts,
            "flags": set(),
            "seen_at": now,
        }
    else:
        flow_map.move_to_end(key)

    flow = flow_map[key]

    flow["packet_count"] += 1
    flow["byte_count"] += packet["packet_size"]
    flow["start_time"] = min(flow["start_time"], ts)
    flow["last_time"] = max(flow["last_time"], ts)
    flow["seen_at"] = now

    tcp_flags = packet["tcp_flags"]

    if tcp_flags is not None:
        for flag in tcp_flags:
            flow["flags"].add(flag)


def get_snapshot(table, limit, now):
    expire_flows(table, now)

    flow_map = table["flows"]
    result = []

    for key, flow in reversed(flow_map.items()):
        if len(result) >= limit:
            break

        result.append(flow_to_dict(key, flow))

    return len(flow_map), result


def take_expired(table, now):
    expire_flows(table, now)

    items = table["expired"]
    table["expired"] = []

    return items


def take_all(table):
    items = table["expired"]
    table["expired"] = []

    for key, flow in table["flows"].items():
        items.append(flow_to_dict(key, flow))

    table["flows"].clear()

    return items
