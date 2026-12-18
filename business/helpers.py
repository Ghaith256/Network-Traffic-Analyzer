def get_first_key(ordered_dict):
    for key in ordered_dict:
        return key

    return None


def get_first_value(ordered_dict):
    for value in ordered_dict.values():
        return value

    return None


def get_last_value(ordered_dict):
    for value in reversed(ordered_dict.values()):
        return value

    return None


def expire_by_time(entries, now, max_age):
    while len(entries) > 0:
        oldest_time = get_first_value(entries)

        if now - oldest_time <= max_age:
            break

        entries.popitem(last=False)


def expire_by_latest(groups, now, max_age):
    while len(groups) > 0:
        oldest_group = get_first_value(groups)
        latest_time = get_last_value(oldest_group)

        if latest_time is not None and now - latest_time <= max_age:
            break

        groups.popitem(last=False)
