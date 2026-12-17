from business import flows
from config import FLOW_IDLE_TIMEOUT_SECONDS

clock_state = {"now": 0.0}


def fake_clock():
    return clock_state["now"]


def make_table(max_flows=3):
    clock_state["now"] = 0.0
    return flows.create_table(
        FLOW_IDLE_TIMEOUT_SECONDS,
        max_flows,
        100,
        clock=fake_clock,
    )


def packet(**changes):
    data = {
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
        "src_port": 5000, "dst_port": 80, "protocol": "TCP",
        "packet_size": 60, "ts": 100.0, "tcp_flags": "S",
    }
    data.update(changes)
    return data


def test_same_5_tuple_is_one_flow():
    table = make_table()

    flows.update_flow(table, packet())
    flows.update_flow(table, packet(ts=101.5, packet_size=100, tcp_flags="PA"))

    total, flow_list = flows.get_snapshot(table, 10)

    assert total == 1
    assert flow_list[0]["packet_count"] == 2
    assert flow_list[0]["byte_count"] == 160
    assert flow_list[0]["duration"] == 1.5
    assert flow_list[0]["tcp_flags"] == "SPA"


def test_reverse_direction_is_separate():
    table = make_table()

    flows.update_flow(table, packet())
    flows.update_flow(table, packet(src_ip="10.0.0.2", dst_ip="10.0.0.1",
                                    src_port=80, dst_port=5000))

    total, flow_list = flows.get_snapshot(table, 10)

    assert total == 2


def test_idle_flow_expires():
    table = make_table()

    flows.update_flow(table, packet())
    clock_state["now"] = FLOW_IDLE_TIMEOUT_SECONDS + 1

    total, flow_list = flows.get_snapshot(table, 10)

    assert total == 0


def test_cap_drops_stalest():
    table = make_table()

    flows.update_flow(table, packet(dst_port=1))
    flows.update_flow(table, packet(dst_port=2))
    flows.update_flow(table, packet(dst_port=3))
    flows.update_flow(table, packet(dst_port=1))
    flows.update_flow(table, packet(dst_port=4))

    total, flow_list = flows.get_snapshot(table, 10)
    ports = []

    for flow in flow_list:
        ports.append(flow["dst_port"])

    assert ports == [4, 1, 3]


def test_no_ip_is_skipped():
    table = make_table()

    flows.update_flow(table, packet(src_ip=None, dst_ip=None))

    total, flow_list = flows.get_snapshot(table, 10)

    assert total == 0


def test_idle_flow_goes_to_expired_once():
    table = make_table()

    flows.update_flow(table, packet())
    clock_state["now"] = FLOW_IDLE_TIMEOUT_SECONDS + 1

    expired = flows.take_expired(table)

    assert len(expired) == 1
    assert expired[0]["packet_count"] == 1
    assert flows.take_expired(table) == []


def test_evicted_flow_goes_to_expired():
    table = make_table()

    flows.update_flow(table, packet(dst_port=1))
    flows.update_flow(table, packet(dst_port=2))
    flows.update_flow(table, packet(dst_port=3))
    flows.update_flow(table, packet(dst_port=4))

    expired = flows.take_expired(table)

    assert len(expired) == 1
    assert expired[0]["dst_port"] == 1


def test_take_all_returns_active_flows_and_empties_table():
    table = make_table()

    flows.update_flow(table, packet(dst_port=1))
    flows.update_flow(table, packet(dst_port=2))

    items = flows.take_all(table)
    total, flow_list = flows.get_snapshot(table, 10)

    assert len(items) == 2
    assert total == 0


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print("OK", name)