from threading import Thread, Event

from config import (
    ALERTS_LIMIT,
    PERSIST_INTERVAL_SECONDS,
    PERSIST_JOIN_TIMEOUT,
)
from business import state
from data_access import database

_stop_event = Event()
_thread = None


def _write_batches(packets: list, flows: list, alerts: list):
    try:
        database.insert_packets(packets)
    except Exception as error:
        print(f"[Persistence Error] packets: {type(error).__name__}: {error}")

    try:
        database.insert_flows(flows)
    except Exception as error:
        print(f"[Persistence Error] flows: {type(error).__name__}: {error}")

    try:
        database.insert_alerts(alerts)
    except Exception as error:
        print(f"[Persistence Error] alerts: {type(error).__name__}: {error}")


def flush():
    packets = state.take_pending_packets()
    flows = state.take_expired_flows()
    alerts = state.take_pending_alerts()

    _write_batches(packets, flows, alerts)


def flush_all():
    packets = state.take_pending_packets()
    flows = state.take_all_flows()
    alerts = state.take_pending_alerts()

    _write_batches(packets, flows, alerts)

    print(
        f"[Persistence] Final flush: {len(packets)} packets, "
        f"{len(flows)} flows, {len(alerts)} alerts."
    )


def _persist_loop():
    while True:
        stopped = _stop_event.wait(PERSIST_INTERVAL_SECONDS)

        if stopped:
            break

        flush()


def prepare_database():
    database.init_database()


def start():
    global _thread

    if _thread is not None and _thread.is_alive():
        return

    database.init_database()

    saved_alerts = database.get_recent_alerts(ALERTS_LIMIT)
    state.load_alerts(saved_alerts)
    print(f"[Persistence] Reloaded {len(saved_alerts)} alerts from the database.")

    _stop_event.clear()
    _thread = Thread(target=_persist_loop, name="PersistenceThread", daemon=True)
    _thread.start()


def stop():
    _stop_event.set()

    if _thread is not None:
        _thread.join(timeout=PERSIST_JOIN_TIMEOUT)

    flush_all()


def get_packet_history(limit: int) -> list:
    return database.get_recent_packets(limit)


def get_flow_history(limit: int) -> list:
    return database.get_recent_flows(limit)