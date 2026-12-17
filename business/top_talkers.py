from config import MAX_FLOWS
from business import state


def get_sort_key(talker: dict) -> tuple:
    return (talker["packet_count"], talker["byte_count"])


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

    talkers = list(totals.values())
    talkers.sort(key=get_sort_key, reverse=True)

    return len(talkers), talkers[:limit]