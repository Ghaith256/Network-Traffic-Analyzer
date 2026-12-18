from business.detectors import port_scan
from config import (
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_SECONDS,
    PORT_SCAN_COOLDOWN_SECONDS,
)


def send(port, ts, src="10.0.0.1", flags="S"):
    return port_scan.check_packet({
        "protocol": "TCP",
        "tcp_flags": flags,
        "src_ip": src,
        "dst_port": port,
        "ts": ts,
    })


def scan(count, start, step=0.01, src="10.0.0.1", flags="S", first_port=1):
    alerts = []

    for i in range(count):
        alert = send(first_port + i, start + i * step, src, flags)

        if alert is not None:
            alerts.append(alert)

    return alerts


def test_scan_gives_one_alert():
    port_scan.reset()
    alerts = scan(PORT_SCAN_THRESHOLD * 50, 100.0)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "port_scan"
    assert alerts[0]["source"] == "10.0.0.1"


def test_below_threshold_gives_no_alert():
    port_scan.reset()

    assert scan(PORT_SCAN_THRESHOLD - 1, 100.0) == []


def test_repeated_port_is_not_counted_twice():
    port_scan.reset()

    for i in range(PORT_SCAN_THRESHOLD * 25):
        assert send(80, 100.0 + i * 0.001) is None


def test_syn_ack_is_ignored():
    port_scan.reset()

    assert scan(PORT_SCAN_THRESHOLD * 5, 100.0, flags="SA") == []


def test_slow_ports_give_no_alert():
    port_scan.reset()
    slow_step = PORT_SCAN_WINDOW_SECONDS + 1

    assert scan(PORT_SCAN_THRESHOLD * 2, 100.0, step=slow_step) == []


def test_window_is_sliding_not_fixed():
    port_scan.reset()

    assert len(scan(PORT_SCAN_THRESHOLD, 104.5, step=0.05)) == 1


def test_sources_are_separate():
    port_scan.reset()

    assert scan(PORT_SCAN_THRESHOLD - 1, 100.0, src="a") == []
    assert scan(PORT_SCAN_THRESHOLD - 1, 100.0, src="b", first_port=500) == []


def test_no_second_alert_during_cooldown():
    port_scan.reset()

    assert len(scan(PORT_SCAN_THRESHOLD * 2, 100.0)) == 1
    assert len(scan(PORT_SCAN_THRESHOLD * 2, 101.0, first_port=5000)) == 0


def test_alert_again_after_cooldown():
    port_scan.reset()
    later = 100.0 + PORT_SCAN_COOLDOWN_SECONDS + 10

    assert len(scan(PORT_SCAN_THRESHOLD * 2, 100.0)) == 1
    assert len(scan(PORT_SCAN_THRESHOLD * 2, later, first_port=5000)) == 1


ALL_TESTS = [
    test_scan_gives_one_alert,
    test_below_threshold_gives_no_alert,
    test_repeated_port_is_not_counted_twice,
    test_syn_ack_is_ignored,
    test_slow_ports_give_no_alert,
    test_window_is_sliding_not_fixed,
    test_sources_are_separate,
    test_no_second_alert_during_cooldown,
    test_alert_again_after_cooldown,
]


if __name__ == "__main__":
    for test in ALL_TESTS:
        test()
        print("OK", test.__name__)
