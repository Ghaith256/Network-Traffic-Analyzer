from business import flows
from config import FLOW_IDLE_TIMEOUT_SECONDS


def make_table(max_flows=3):
    return flows.create_table(FLOW_IDLE_TIMEOUT_SECONDS, max_flows, 100)


def make_packet(
    src_ip="10.0.0.1",
    dst_ip="10.0.0.2",
    src_port=5000,
    dst_port=80,
    protocol="TCP",
    packet_size=60,
    ts=100.0,
    tcp_flags="S",
):
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_size": packet_size,
        "ts": ts,
        "tcp_flags": tcp_flags,
    }


def test_same_5_tuple_is_one_flow():
    table = make_table()

    flows.update_flow(table, make_packet(), 0.0)
    flows.update_flow(table, make_packet(ts=101.5, packet_size=100, tcp_flags="PA"), 0.0)

    total, flow_list = flows.get_snapshot(table, 10, 0.0)

    assert total == 1
    assert flow_list[0]["packet_count"] == 2
    assert flow_list[0]["byte_count"] == 160
    assert flow_list[0]["duration"] == 1.5
    assert flow_list[0]["tcp_flags"] == "SPA"


def test_reverse_direction_is_separate():
    table = make_table()

    flows.update_flow(table, make_packet(), 0.0)
    reply = make_packet(src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=5000)
    flows.update_flow(table, reply, 0.0)

    total, flow_list = flows.get_snapshot(table, 10, 0.0)

    assert total == 2


def test_idle_flow_expires():
    table = make_table()

    flows.update_flow(table, make_packet(), 0.0)

    later = FLOW_IDLE_TIMEOUT_SECONDS + 1
    total, flow_list = flows.get_snapshot(table, 10, later)

    assert total == 0


def test_cap_drops_stalest():
    table = make_table()

    flows.update_flow(table, make_packet(dst_port=1), 0.0)
    flows.update_flow(table, make_packet(dst_port=2), 0.0)
    flows.update_flow(table, make_packet(dst_port=3), 0.0)
    flows.update_flow(table, make_packet(dst_port=1), 0.0)
    flows.update_flow(table, make_packet(dst_port=4), 0.0)

    total, flow_list = flows.get_snapshot(table, 10, 0.0)
    ports = []

    for flow in flow_list:
        ports.append(flow["dst_port"])

    assert ports == [4, 1, 3]


def test_no_ip_is_skipped():
    table = make_table()

    flows.update_flow(table, make_packet(src_ip=None, dst_ip=None), 0.0)

    total, flow_list = flows.get_snapshot(table, 10, 0.0)

    assert total == 0


def test_idle_flow_goes_to_expired_once():
    table = make_table()

    flows.update_flow(table, make_packet(), 0.0)

    later = FLOW_IDLE_TIMEOUT_SECONDS + 1
    expired = flows.take_expired(table, later)

    assert len(expired) == 1
    assert expired[0]["packet_count"] == 1
    assert flows.take_expired(table, later) == []


def test_evicted_flow_goes_to_expired():
    table = make_table()

    flows.update_flow(table, make_packet(dst_port=1), 0.0)
    flows.update_flow(table, make_packet(dst_port=2), 0.0)
    flows.update_flow(table, make_packet(dst_port=3), 0.0)
    flows.update_flow(table, make_packet(dst_port=4), 0.0)

    expired = flows.take_expired(table, 0.0)

    assert len(expired) == 1
    assert expired[0]["dst_port"] == 1


def test_take_all_returns_active_flows_and_empties_table():
    table = make_table()

    flows.update_flow(table, make_packet(dst_port=1), 0.0)
    flows.update_flow(table, make_packet(dst_port=2), 0.0)

    items = flows.take_all(table)
    total, flow_list = flows.get_snapshot(table, 10, 0.0)

    assert len(items) == 2
    assert total == 0


def test_non_tcp_flow_has_no_flags():
    table = make_table()

    flows.update_flow(table, make_packet(protocol="UDP", tcp_flags=None), 0.0)

    total, flow_list = flows.get_snapshot(table, 10, 0.0)

    assert flow_list[0]["tcp_flags"] is None


ALL_TESTS = [
    test_same_5_tuple_is_one_flow,
    test_reverse_direction_is_separate,
    test_idle_flow_expires,
    test_cap_drops_stalest,
    test_no_ip_is_skipped,
    test_idle_flow_goes_to_expired_once,
    test_evicted_flow_goes_to_expired,
    test_take_all_returns_active_flows_and_empties_table,
    test_non_tcp_flow_has_no_flags,
]


if __name__ == "__main__":
    for test in ALL_TESTS:
        test()
        print("OK", test.__name__)
