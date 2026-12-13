import unittest

from business.flows import FlowTable


def packet(**changes):
    data = {
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
        "src_port": 5000, "dst_port": 80, "protocol": "TCP",
        "packet_size": 60, "ts": 100.0, "tcp_flags": "S",
    }
    data.update(changes)
    return data


class FlowTableTest(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.table = FlowTable(60, 3, clock=lambda: self.now)

    def test_same_5_tuple_is_one_flow(self):
        self.table.update(packet())
        self.table.update(packet(ts=101.5, packet_size=100, tcp_flags="PA"))
        total, flows = self.table.snapshot(10)
        self.assertEqual(total, 1)
        self.assertEqual(flows[0]["packet_count"], 2)
        self.assertEqual(flows[0]["byte_count"], 160)
        self.assertEqual(flows[0]["duration"], 1.5)
        self.assertEqual(flows[0]["tcp_flags"], "SPA")

    def test_reverse_direction_is_separate(self):
        self.table.update(packet())
        self.table.update(packet(src_ip="10.0.0.2", dst_ip="10.0.0.1",
                                 src_port=80, dst_port=5000))
        self.assertEqual(self.table.snapshot(10)[0], 2)

    def test_idle_flow_expires(self):
        self.table.update(packet())
        self.now = 61
        self.assertEqual(self.table.snapshot(10)[0], 0)

    def test_cap_drops_stalest(self):
        for port in (1, 2, 3):
            self.table.update(packet(dst_port=port))
        self.table.update(packet(dst_port=1))  # port 2 is now stalest
        self.table.update(packet(dst_port=4))
        ports = [f["dst_port"] for f in self.table.snapshot(10)[1]]
        self.assertEqual(ports, [4, 1, 3])

    def test_no_ip_is_skipped(self):
        self.table.update(packet(src_ip=None, dst_ip=None))
        self.assertEqual(self.table.snapshot(10)[0], 0)


if __name__ == "__main__":
    unittest.main()
