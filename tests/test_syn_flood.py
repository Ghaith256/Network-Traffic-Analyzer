from business.detectors import syn_flood
from config import (
    SYN_FLOOD_THRESHOLD,
    SYN_FLOOD_WINDOW_SECONDS,
    SYN_FLOOD_COOLDOWN_SECONDS,
)


def send(src, sport, dport, ts, flags="S", dst="10.0.0.2"):
    return syn_flood.check_packet({
        "protocol": "TCP",
        "tcp_flags": flags,
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
        "ts": ts,
    })


def flood(count, start, first_sport=1000, dport=80, step=0.001):
    alerts = []

    for i in range(count):
        alert = send("10.0.0.1", first_sport + i, dport, start + i * step)

        if alert is not None:
            alerts.append(alert)

    return alerts


def test_flood_gives_one_alert():
    syn_flood.reset()
    alerts = flood(SYN_FLOOD_THRESHOLD * 50, 100.0)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "syn_flood"
    assert alerts[0]["source"] == "10.0.0.1"


def test_below_threshold_gives_no_alert():
    syn_flood.reset()

    assert flood(SYN_FLOOD_THRESHOLD - 1, 100.0) == []


def test_completed_handshakes_give_no_alert():
    syn_flood.reset()

    for i in range(SYN_FLOOD_THRESHOLD * 10):
        ts = 100.0 + i * 0.001

        assert send("10.0.0.1", 1000 + i, 80, ts) is None
        assert send("10.0.0.1", 1000 + i, 80, ts, flags="A") is None


def test_server_syn_ack_is_ignored():
    syn_flood.reset()

    for i in range(SYN_FLOOD_THRESHOLD * 5):
        ts = 100.0 + i * 0.001

        assert send("10.0.0.2", 80, 1000 + i, ts, flags="SA", dst="10.0.0.1") is None


def test_many_ports_is_not_a_syn_flood():
    syn_flood.reset()

    for i in range(SYN_FLOOD_THRESHOLD * 10):
        assert send("10.0.0.1", 40000, i + 1, 100.0 + i * 0.001) is None


def test_slow_syns_give_no_alert():
    syn_flood.reset()
    slow_step = SYN_FLOOD_WINDOW_SECONDS + 1

    assert flood(SYN_FLOOD_THRESHOLD * 2, 100.0, step=slow_step) == []


def test_retransmitted_syn_counts_once():
    syn_flood.reset()

    for i in range(SYN_FLOOD_THRESHOLD * 5):
        assert send("10.0.0.1", 40000, 80, 100.0 + i * 0.001) is None


def test_different_sources_same_target():
    syn_flood.reset()
    alerts = []

    for i in range(SYN_FLOOD_THRESHOLD * 3):
        source = "10.1.0." + str(i % 250)
        alert = send(source, 1000 + i, 80, 100.0 + i * 0.001)

        if alert is not None:
            alerts.append(alert)

    assert len(alerts) == 1


def test_different_targets_are_separate():
    syn_flood.reset()

    assert flood(SYN_FLOOD_THRESHOLD - 1, 100.0, dport=80) == []
    assert flood(SYN_FLOOD_THRESHOLD - 1, 100.0, dport=81, first_sport=5000) == []


def test_no_second_alert_during_cooldown():
    syn_flood.reset()
    count = SYN_FLOOD_THRESHOLD * 5

    assert len(flood(count, 100.0)) == 1
    assert len(flood(count, 101.0, first_sport=9000)) == 0


def test_alert_again_after_cooldown():
    syn_flood.reset()
    count = SYN_FLOOD_THRESHOLD * 5
    later = 100.0 + SYN_FLOOD_COOLDOWN_SECONDS + 10

    assert len(flood(count, 100.0)) == 1
    assert len(flood(count, later, first_sport=9000)) == 1


ALL_TESTS = [
    test_flood_gives_one_alert,
    test_below_threshold_gives_no_alert,
    test_completed_handshakes_give_no_alert,
    test_server_syn_ack_is_ignored,
    test_many_ports_is_not_a_syn_flood,
    test_slow_syns_give_no_alert,
    test_retransmitted_syn_counts_once,
    test_different_sources_same_target,
    test_different_targets_are_separate,
    test_no_second_alert_during_cooldown,
    test_alert_again_after_cooldown,
]


if __name__ == "__main__":
    for test in ALL_TESTS:
        test()
        print("OK", test.__name__)
