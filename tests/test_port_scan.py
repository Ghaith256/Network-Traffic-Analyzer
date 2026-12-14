from business.detectors import port_scan


def send(port, ts, src="10.0.0.1", flags="S"):
    return port_scan.check_packet({
        "protocol": "TCP",
        "tcp_flags": flags,
        "src_ip": src,
        "dst_port": port,
        "ts": ts
    })


def scan(ports, start, step=0.01, **kwargs):
    results = [send(p, start + i * step, **kwargs) for i, p in enumerate(ports)]
    return [alert for alert in results if alert]


def test_scan_gives_one_alert():
    assert len(scan(range(1, 1001), 100.0)) == 1


def test_19_ports_gives_no_alert():
    assert scan(range(1, 20), 100.0) == []


def test_repeated_port_is_not_counted_twice():
    assert scan([80] * 500, 100.0) == []


def test_syn_ack_is_ignored():
    assert scan(range(1, 100), 100.0, flags="SA") == []


def test_slow_ports_give_no_alert():
    assert scan(range(1, 100), 100.0, step=0.3) == []


def test_window_slides_across_blocks():
    assert len(scan(range(1, 21), 104.0, step=0.1)) == 1


def test_sources_are_separate():
    assert scan(range(1, 11), 100.0, src="a") == []
    assert scan(range(11, 21), 100.0, src="b") == []


def test_alerts_again_after_quiet_time():
    assert len(scan(range(1, 30), 100.0)) == 1
    assert scan(range(1, 30), 130.0) == []
    assert len(scan(range(1, 30), 200.0)) == 1


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            port_scan.reset()
            test()
            print("OK", name)
