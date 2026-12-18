from statistics import fmean, pstdev

from config import BASELINE_SECONDS, BASELINE_WINDOW_SECONDS, SPIKE_MIN_PPS


def calculate_baseline(samples):
    return {"mean": fmean(samples), "std": pstdev(samples)}


def record_sample(samples, pps):
    samples.append(pps)

    if len(samples) > BASELINE_WINDOW_SECONDS:
        samples.pop(0)

    if len(samples) < BASELINE_SECONDS:
        return None

    return calculate_baseline(samples)


def get_threshold(baseline):
    threshold = baseline["mean"] + 3 * baseline["std"]

    if threshold < SPIKE_MIN_PPS:
        return SPIKE_MIN_PPS

    return threshold
