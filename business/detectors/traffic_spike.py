import time
from threading import Thread, Event

from config import BASELINE_SECONDS, SPIKE_QUIET_SECONDS
from business import state
from business.baseline import get_threshold, record_sample

_stop_event = Event()
_thread = None


def build_alert(pps, threshold, packet_count, top_source_ip, top_source_packets):
    source = "network"
    detail = f"{pps:.0f} PPS exceeded threshold of {threshold:.0f} PPS"

    if top_source_ip is not None:
        source = top_source_ip
        percent = round(top_source_packets * 100 / packet_count)
        detail += f", top sender {source} ({percent}%)"

    return {
        "type": "traffic_spike",
        "source": source,
        "time": time.time(),
        "detail": detail,
    }


def _monitor_loop():
    samples = []
    baseline = None
    quiet_left = 0

    sample = state.take_traffic_sample()
    last_total = sample["total_packets"]
    last_time = time.monotonic()

    while True:
        stopped = _stop_event.wait(1)

        if stopped:
            break

        sample = state.take_traffic_sample()
        now = time.monotonic()

        packet_count = sample["total_packets"] - last_total
        pps = packet_count / (now - last_time)

        last_total = sample["total_packets"]
        last_time = now

        if not sample["sniffer_running"]:
            continue

        if baseline is not None:
            threshold = get_threshold(baseline)

            if pps > threshold:
                if quiet_left == 0:
                    alert = build_alert(
                        pps,
                        threshold,
                        packet_count,
                        sample["top_source_ip"],
                        sample["top_source_packets"],
                    )
                    state.add_alert(alert)
                    print(f"[Alert] {alert['detail']}")

                quiet_left = SPIKE_QUIET_SECONDS
                continue

            if quiet_left > 0:
                quiet_left -= 1

        new_baseline = record_sample(samples, pps)

        if new_baseline is None:
            continue

        if baseline is None:
            print(
                f"[Baseline] Ready after {BASELINE_SECONDS}s: "
                f"mean={new_baseline['mean']:.2f} std={new_baseline['std']:.2f} "
                f"threshold={get_threshold(new_baseline):.2f}"
            )

        baseline = new_baseline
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
