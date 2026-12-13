# business/flows.py

"""
One-way flow table keyed by the 5-tuple.

This module has no lock of its own: business/state.py owns the table
and only touches it while holding the shared lock.
"""

import time
from collections import OrderedDict
from itertools import islice

# Same letter order Scapy uses for TCP flags.
TCP_FLAG_ORDER = "FSRPAUEC"


class FlowTable:
    def __init__(self, idle_timeout, max_flows, clock=time.monotonic):
        self.idle_timeout = idle_timeout
        self.max_flows = max_flows
        self._clock = clock
        # Ordered from least recently updated to most recently updated.
        self._flows = OrderedDict()

    def update(self, packet):
        """Add one parsed packet to its flow. Packets without IPs are skipped."""
        if packet["src_ip"] is None or packet["dst_ip"] is None:
            return

        now = self._clock()
        self._expire(now)

        key = (
            packet["src_ip"],
            packet["dst_ip"],
            packet["src_port"],
            packet["dst_port"],
            packet["protocol"],
        )
        ts = packet["ts"]
        flow = self._flows.get(key)

        if flow is None:
            if len(self._flows) >= self.max_flows:
                self._flows.popitem(last=False)  # drop the stalest flow

            flow = self._flows[key] = {
                "packet_count": 0,
                "byte_count": 0,
                "start_time": ts,
                "last_time": ts,
                "flags": set(),
            }
        else:
            self._flows.move_to_end(key)

        flow["packet_count"] += 1
        flow["byte_count"] += packet["packet_size"]
        flow["start_time"] = min(flow["start_time"], ts)
        flow["last_time"] = max(flow["last_time"], ts)
        flow["flags"].update(packet["tcp_flags"] or "")
        flow["seen_at"] = now

    def snapshot(self, limit):
        """Return (active_flow_count, newest `limit` flows as new dicts)."""
        self._expire(self._clock())
        newest = islice(reversed(self._flows.items()), limit)
        return len(self._flows), [self._to_dict(k, f) for k, f in newest]

    def _expire(self, now):
        # Idle time uses arrival time, not packet time, so replaying
        # an old PCAP does not expire its flows immediately.
        while self._flows:
            oldest = next(iter(self._flows.values()))
            if now - oldest["seen_at"] < self.idle_timeout:
                break
            self._flows.popitem(last=False)

    @staticmethod
    def _to_dict(key, flow):
        src_ip, dst_ip, src_port, dst_port, protocol = key
        flags = "".join(f for f in TCP_FLAG_ORDER if f in flow["flags"])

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
            "tcp_flags": flags if protocol == "TCP" else None,
        }
