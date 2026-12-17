from business import state


def standardize_alert(alert: dict) -> dict:
    return {
        "type": alert.get("type"),
        "source": alert.get("source"),
        "time": alert.get("time"),
        "detail": alert.get("detail"),
    }


def get_recent_alerts(limit: int) -> list:
    stored_alerts = state.get_alerts(limit)
    result = []

    for alert in stored_alerts:
        result.append(standardize_alert(alert))

    return result