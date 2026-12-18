import os
from threading import Thread, Event, Lock

from scapy.all import sniff, conf, PcapReader

from config import (
    SCAPY_INTERFACE,
    BPF_FILTER,
    SNIFF_TIMEOUT,
    SNIFFER_JOIN_TIMEOUT,
)
from business.parser import parse_packet
from business import state
from business.detectors import port_scan, syn_flood

REPLAY_MIN_GAP_SECONDS = 0.01
REPLAY_MAX_GAP_SECONDS = 1.0

_stop_event = Event()
_thread = None
_thread_lock = Lock()


def _store_alert(alert: dict):
    state.add_alert(alert)
    print(f"[Alert] {alert['type']} from {alert['source']}: {alert['detail']}")


def _handle_packet(packet):
    packet_data = parse_packet(packet)

    if packet_data is None:
        return

    state.add_packet(packet_data)

    alert = port_scan.check_packet(packet_data)

    if alert is not None:
        _store_alert(alert)

    alert = syn_flood.check_packet(packet_data)

    if alert is not None:
        _store_alert(alert)


def _capture_loop():
    capture_error = None
    sock = None

    try:
        sock = conf.L2listen(iface=SCAPY_INTERFACE, filter=BPF_FILTER)

        while not _stop_event.is_set():
            sniff(
                opened_socket=sock,
                prn=_handle_packet,
                store=False,
                timeout=SNIFF_TIMEOUT,
            )

    except Exception as error:
        capture_error = f"{type(error).__name__}: {error}"
        print(f"[Sniffer Error] {capture_error}")

    finally:
        if sock is not None:
            sock.close()
        state.set_sniffer_status(running=False, error=capture_error)


def _replay_loop(path: str):
    replay_error = None
    reader = None
    last_packet_time = None

    try:
        reader = PcapReader(path)

        for packet in reader:
            if _stop_event.is_set():
                break

            packet_time = float(packet.time)

            if last_packet_time is not None:
                gap = packet_time - last_packet_time

                if gap > REPLAY_MIN_GAP_SECONDS:
                    if gap > REPLAY_MAX_GAP_SECONDS:
                        gap = REPLAY_MAX_GAP_SECONDS

                    stopped = _stop_event.wait(gap)

                    if stopped:
                        break

            last_packet_time = packet_time
            _handle_packet(packet)

        if _stop_event.is_set():
            print(f"[Replay] Stopped: {path}")
        else:
            print(f"[Replay] Finished: {path}")

    except Exception as error:
        replay_error = f"{type(error).__name__}: {error}"
        print(f"[Replay Error] {replay_error}")

    finally:
        if reader is not None:
            reader.close()
        state.set_sniffer_status(running=False, error=replay_error)


def _start_thread(replay_path) -> bool:
    global _thread

    with _thread_lock:
        if _thread is not None and _thread.is_alive():
            print("[Sniffer] Already running.")
            return False

        _stop_event.clear()
        state.set_sniffer_status(running=True, error=None)

        if replay_path is None:
            _thread = Thread(
                target=_capture_loop,
                name="PacketSnifferThread",
                daemon=True,
            )
        else:
            _thread = Thread(
                target=_replay_loop,
                args=(replay_path,),
                name="PcapReplayThread",
                daemon=True,
            )

        _thread.start()
        return True


def start() -> bool:
    started = _start_thread(None)

    if started:
        print("[Sniffer] Started successfully.")

    return started


def start_replay(path: str) -> bool:
    if not os.path.isfile(path):
        print(f"[Replay Error] File not found: {path}")
        state.set_sniffer_status(running=False, error=f"File not found: {path}")
        return False

    started = _start_thread(path)

    if started:
        print(f"[Replay] Started: {path}")

    return started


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
