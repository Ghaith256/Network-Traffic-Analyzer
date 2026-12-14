from statistics import fmean, pstdev

import config


def calculate_baseline(samples):
    return {"mean": fmean(samples), "std": pstdev(samples)}


def record_sample(samples, pps):
    samples.append(pps)
    if len(samples) < config.BASELINE_SECONDS:
        return None
    return calculate_baseline(samples)


def get_threshold(baseline):
    return max(baseline["mean"] + 3 * baseline["std"], config.SPIKE_MIN_PPS)
