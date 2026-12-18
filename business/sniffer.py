import os
import time
from threading import Thread, Event, Lock
from scapy.all import sniff, conf

from config import (
    SCAPY_INTERFACE,
    BPF_FILTER,
    SNIFF_TIMEOUT,
    SNIFFER_JOIN_TIMEOUT
)
from business.parser import parse_packet
from business import state
from business.detectors import port_scan, syn_flood

_stop_event = Event()
_thread = None
_thread_lock = Lock()

def _handle_packet(packet):
    """Parse a captured packet and store its data."""
    packet_data = parse_packet(packet)

    if packet_data is None:
        return

    state.add_packet(packet_data)

    for detector in (port_scan, syn_flood):
        alert = detector.check_packet(packet_data)
        if alert is not None:
            state.add_alert(alert)
            print(f"[Alert] {alert['type']} from {alert['source']}: {alert['detail']}")


def _capture_loop():
    """Run Scapy capture until a stop signal is received."""
    capture_error = None
    sock = None

    try:
        sock = conf.L2listen(iface=SCAPY_INTERFACE, filter=BPF_FILTER)

        while not _stop_event.is_set():
            sniff(
                opened_socket=sock,
                prn=_handle_packet,
                store=False,
                timeout=SNIFF_TIMEOUT
            )

    except Exception as error:
        capture_error = f"{type(error).__name__}: {error}"
        print(f"[Sniffer Error] {capture_error}")

    finally:
        if sock is not None:
            sock.close()
        state.set_sniffer_status(running=False, error=capture_error)


def start() -> bool:
    """Start the sniffer thread if it is not already running."""
    global _thread

    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            print("[Sniffer] Already running.")
            return False

        _stop_event.clear()
        state.set_sniffer_status(running=True, error=None)

        _thread = Thread(
            target=_capture_loop,
            name="PacketSnifferThread",
            daemon=True
        )
        _thread.start()

        print("[Sniffer] Started successfully.")
        return True


def stop():
    with _thread_lock:
        if _thread is None or not _thread.is_alive():
            state.set_sniffer_status(running=False, error=None)
            return

        _stop_event.set()
        thread_to_stop = _thread

    thread_to_stop.join(timeout=SNIFFER_JOIN_TIMEOUT)

    if thread_to_stop.is_alive():
        print("[Sniffer Warning] Thread did not stop within the configured timeout.")
    else:
        print("[Sniffer] Stopped successfully.")


_last_pkt_time = None


def _paced_handle_packet(packet):
    """Replay packets at roughly their original speed."""
    global _last_pkt_time

    pkt_time = float(packet.time)
    if _last_pkt_time is not None:
        gap = pkt_time - _last_pkt_time
        if gap > 0.01:
            time.sleep(min(gap, 1.0))
    _last_pkt_time = pkt_time

    _handle_packet(packet)


def _replay_loop(path):
    """Read packets from a pcap file instead of a live interface."""
    global _last_pkt_time
    _last_pkt_time = None
    replay_error = None

    try:
        sniff(
            offline=path,
            prn=_paced_handle_packet,
            store=False,
            stop_filter=lambda packet: _stop_event.is_set()
        )
        print(f"[Replay] Finished: {path}")

    except Exception as error:
        replay_error = f"{type(error).__name__}: {error}"
        print(f"[Replay Error] {replay_error}")

    finally:
        state.set_sniffer_status(running=False, error=replay_error)


def start_replay(path) -> bool:
    """Start replaying a pcap file in the sniffer thread."""
    global _thread

    if not os.path.isfile(path):
        print(f"[Replay Error] File not found: {path}")
        state.set_sniffer_status(running=False, error=f"File not found: {path}")
        return False

    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            print("[Sniffer] Already running.")
            return False

        _stop_event.clear()
        state.set_sniffer_status(running=True, error=None)

        _thread = Thread(
            target=_replay_loop,
            args=(path,),
            name="PcapReplayThread",
            daemon=True
        )
        _thread.start()

        print(f"[Replay] Started: {path}")
        return True