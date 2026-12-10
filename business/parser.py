from datetime import datetime, timezone

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6, _ICMPv6


def parse_packet(packet):
    """
    Convert a Scapy packet into a structured dictionary.

    Returns None if the packet cannot be parsed.
    """

    try:
        packet_size = len(packet)
        ts = float(packet.time)

        timestamp = datetime.fromtimestamp(
            ts,
            tz=timezone.utc
        ).isoformat()

        src_mac = packet[Ether].src if Ether in packet else None
        dst_mac = packet[Ether].dst if Ether in packet else None

        src_ip = None
        dst_ip = None
        protocol = "OTHER"

        if IP in packet:
            ip_layer = packet[IP]

            src_ip = ip_layer.src
            dst_ip = ip_layer.dst

            protocol_number = ip_layer.proto

            protocol = {
                6: "TCP",
                17: "UDP",
                1: "ICMP"
            }.get(protocol_number, f"IP-{protocol_number}")

        elif IPv6 in packet:
            ip_layer = packet[IPv6]

            src_ip = ip_layer.src
            dst_ip = ip_layer.dst

            protocol_number = ip_layer.nh

            protocol = {
                6: "TCP",
                17: "UDP",
                58: "ICMPv6"
            }.get(protocol_number, f"IPv6-{protocol_number}")

        src_port = None
        dst_port = None

        tcp_seq = None
        tcp_ack = None
        tcp_data_offset = None
        tcp_reserved = None
        tcp_flags = None
        tcp_window = None
        tcp_checksum = None
        tcp_urgent_pointer = None
        tcp_options = None

        if TCP in packet:
            tcp_layer = packet[TCP]

            protocol = "TCP"

            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport

            tcp_seq = tcp_layer.seq
            tcp_ack = tcp_layer.ack
            tcp_data_offset = tcp_layer.dataofs
            tcp_reserved = tcp_layer.reserved
            tcp_flags = str(tcp_layer.flags)
            tcp_window = tcp_layer.window
            tcp_checksum = tcp_layer.chksum
            tcp_urgent_pointer = tcp_layer.urgptr
            tcp_options = repr(tcp_layer.options)

        elif UDP in packet:
            udp_layer = packet[UDP]

            protocol = "UDP"

            src_port = udp_layer.sport
            dst_port = udp_layer.dport

        elif ICMP in packet:
            protocol = "ICMP"

        elif packet.haslayer(_ICMPv6, _subclass=True):
            protocol = "ICMPv6"

        return {
            "timestamp": timestamp,
            "ts": ts,
            "packet_size": packet_size,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "tcp_seq": tcp_seq,
            "tcp_ack": tcp_ack,
            "tcp_data_offset": tcp_data_offset,
            "tcp_reserved": tcp_reserved,
            "tcp_flags": tcp_flags,
            "tcp_window": tcp_window,
            "tcp_checksum": tcp_checksum,
            "tcp_urgent_pointer": tcp_urgent_pointer,
            "tcp_options": tcp_options
        }

    except Exception as error:
        print(f"[Parser Error] {error}")
        return None
