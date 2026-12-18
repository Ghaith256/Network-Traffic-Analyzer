from datetime import datetime, timezone

from scapy.layers.l2 import Ether
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6, _ICMPv6


def get_ipv4_protocol_name(number):
    if number == 6:
        return "TCP"
    if number == 17:
        return "UDP"
    if number == 1:
        return "ICMP"

    return f"IP-{number}"


def get_ipv6_protocol_name(number):
    if number == 6:
        return "TCP"
    if number == 17:
        return "UDP"
    if number == 58:
        return "ICMPv6"

    return f"IPv6-{number}"


def read_ethernet(packet, data):
    if Ether in packet:
        data["src_mac"] = packet[Ether].src
        data["dst_mac"] = packet[Ether].dst


def read_ip(packet, data):
    if IP in packet:
        ip_layer = packet[IP]

        data["src_ip"] = ip_layer.src
        data["dst_ip"] = ip_layer.dst
        data["protocol"] = get_ipv4_protocol_name(ip_layer.proto)

    elif IPv6 in packet:
        ip_layer = packet[IPv6]

        data["src_ip"] = ip_layer.src
        data["dst_ip"] = ip_layer.dst
        data["protocol"] = get_ipv6_protocol_name(ip_layer.nh)


def read_transport(packet, data):
    if TCP in packet:
        tcp_layer = packet[TCP]

        data["protocol"] = "TCP"
        data["src_port"] = tcp_layer.sport
        data["dst_port"] = tcp_layer.dport

        data["tcp_seq"] = tcp_layer.seq
        data["tcp_ack"] = tcp_layer.ack
        data["tcp_data_offset"] = tcp_layer.dataofs
        data["tcp_reserved"] = tcp_layer.reserved
        data["tcp_flags"] = str(tcp_layer.flags)
        data["tcp_window"] = tcp_layer.window
        data["tcp_checksum"] = tcp_layer.chksum
        data["tcp_urgent_pointer"] = tcp_layer.urgptr
        data["tcp_options"] = repr(tcp_layer.options)

    elif UDP in packet:
        udp_layer = packet[UDP]

        data["protocol"] = "UDP"
        data["src_port"] = udp_layer.sport
        data["dst_port"] = udp_layer.dport

    elif ICMP in packet:
        data["protocol"] = "ICMP"

    elif packet.haslayer(_ICMPv6, _subclass=True):
        data["protocol"] = "ICMPv6"


def parse_packet(packet):
    try:
        ts = float(packet.time)
        timestamp = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

        data = {
            "timestamp": timestamp,
            "ts": ts,
            "packet_size": len(packet),
            "src_mac": None,
            "dst_mac": None,
            "src_ip": None,
            "dst_ip": None,
            "protocol": "OTHER",
            "src_port": None,
            "dst_port": None,
            "tcp_seq": None,
            "tcp_ack": None,
            "tcp_data_offset": None,
            "tcp_reserved": None,
            "tcp_flags": None,
            "tcp_window": None,
            "tcp_checksum": None,
            "tcp_urgent_pointer": None,
            "tcp_options": None,
        }

        read_ethernet(packet, data)
        read_ip(packet, data)
        read_transport(packet, data)

        return data

    except Exception as error:
        print(f"[Parser Error] {error}")
        return None
