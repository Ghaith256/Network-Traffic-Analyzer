from config import MAX_FLOWS
from business import state


def is_bigger(first: dict, second: dict) -> bool:
    if first["packet_count"] != second["packet_count"]:
        return first["packet_count"] > second["packet_count"]

    return first["byte_count"] > second["byte_count"]


def add_to_top_list(top_list: list, talker: dict, limit: int):
    position = 0

    while position < len(top_list):
        if is_bigger(talker, top_list[position]):
            break

        position += 1

    if position >= limit:
        return

    top_list.insert(position, talker)

    if len(top_list) > limit:
        top_list.pop()


def get_top_talkers(limit: int) -> tuple:
    total_active, flows = state.get_flows(MAX_FLOWS)
    totals = {}

    for flow in flows:
        source = flow["src_ip"]

        if source not in totals:
            totals[source] = {
                "source": source,
                "packet_count": 0,
                "byte_count": 0,
                "flow_count": 0,
            }

        totals[source]["packet_count"] += flow["packet_count"]
        totals[source]["byte_count"] += flow["byte_count"]
        totals[source]["flow_count"] += 1

    top_list = []

    for source in totals:
        add_to_top_list(top_list, totals[source], limit)

    return len(totals), top_list
