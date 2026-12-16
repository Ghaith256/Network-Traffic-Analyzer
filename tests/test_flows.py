from business.flows import FlowTable
from config import FLOW_IDLE_TIMEOUT_SECONDS

clock_state = {"now": 0.0}


def fake_clock():
    return clock_state["now"]


def make_table(max_flows=3):
    clock_state["now"] = 0.0
    return FlowTable(FLOW_IDLE_TIMEOUT_SECONDS, max_flows, clock=fake_clock)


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

    table.update(packet())
    table.update(packet(ts=101.5, packet_size=100, tcp_flags="PA"))

    total, flows = table.snapshot(10)

    assert total == 1
    assert flows[0]["packet_count"] == 2
    assert flows[0]["byte_count"] == 160
    assert flows[0]["duration"] == 1.5
    assert flows[0]["tcp_flags"] == "SPA"


def test_reverse_direction_is_separate():
    table = make_table()

    table.update(packet())
    table.update(packet(src_ip="10.0.0.2", dst_ip="10.0.0.1",
                        src_port=80, dst_port=5000))

    total, flows = table.snapshot(10)

    assert total == 2


def test_idle_flow_expires():
    table = make_table()

    table.update(packet())
    clock_state["now"] = FLOW_IDLE_TIMEOUT_SECONDS + 1

    total, flows = table.snapshot(10)

    assert total == 0


def test_cap_drops_stalest():
    table = make_table()

    table.update(packet(dst_port=1))
    table.update(packet(dst_port=2))
    table.update(packet(dst_port=3))
    table.update(packet(dst_port=1))
    table.update(packet(dst_port=4))

    total, flows = table.snapshot(10)
    ports = []

    for flow in flows:
        ports.append(flow["dst_port"])

    assert ports == [4, 1, 3]


def test_no_ip_is_skipped():
    table = make_table()

    table.update(packet(src_ip=None, dst_ip=None))

    total, flows = table.snapshot(10)

    assert total == 0


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print("OK", name)