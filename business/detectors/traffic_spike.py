import time
from collections import deque
from threading import Thread, Event

from config import (
    BASELINE_SECONDS,
    BASELINE_WINDOW_SECONDS,
    SPIKE_QUIET_SECONDS,
)
from business import state
from business.baseline import get_threshold, record_sample

_stop_event = Event()
_thread = None


def build_alert(pps, threshold, packet_count, top_source):
    source = "network"
    detail = f"{pps:.0f} PPS exceeded threshold of {threshold:.0f} PPS"

    if top_source is not None:
        source, source_packets = top_source
        detail += f", top sender {source} ({source_packets / packet_count:.0%})"

    return {
        "type": "traffic_spike",
        "source": source,
        "time": time.time(),
        "detail": detail,
    }


def _monitor_loop():
    samples = deque(maxlen=BASELINE_WINDOW_SECONDS)
    baseline = None
    quiet_left = 0
    last_total, _, _ = state.take_traffic_sample()
    last_time = time.monotonic()

    while not _stop_event.wait(1):
        total, sniffer_running, top_source = state.take_traffic_sample()
        now = time.monotonic()
        packet_count = total - last_total
        pps = packet_count / (now - last_time)
        last_total, last_time = total, now

        if not sniffer_running:
            continue

        if baseline is not None:
            threshold = get_threshold(baseline)

            if pps > threshold:
                if quiet_left == 0:
                    alert = build_alert(pps, threshold, packet_count, top_source)
                    state.add_alert(alert)
                    print(f"[Alert] {alert['detail']}")

                quiet_left = SPIKE_QUIET_SECONDS
                continue

            quiet_left = max(quiet_left - 1, 0)

        updated = record_sample(samples, pps)

        if updated is None:
            continue

        if baseline is None:
            print(
                f"[Baseline] Ready after {BASELINE_SECONDS}s: "
                f"mean={updated['mean']:.2f} std={updated['std']:.2f} "
                f"threshold={get_threshold(updated):.2f}"
            )

        baseline = updated
        state.set_baseline(baseline)


def start():
    global _thread

    if _thread is not None and _thread.is_alive():
        return

    _stop_event.clear()
    _thread = Thread(target=_monitor_loop, name="TrafficSpikeThread", daemon=True)
    _thread.start()


def stop():
    _stop_event.set()

    if _thread is not None:
        _thread.join(timeout=3)