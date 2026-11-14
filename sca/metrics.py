"""Evaluation metrics: how good an attack is, and whether a device leaks.

Attack metrics (Standaert, Malkin, Yung, EUROCRYPT 2009):
  * success rate SR(n): fraction of independent experiments in which the
    correct key is ranked first after n traces. I report it for the full
    key (all 16 bytes first at once), which is what an attacker needs.
  * guessing entropy: average log2(rank + 1) of the correct byte, i.e. how
    many bits of key search are left per byte (0 = found, 8 = no info).
  * N90: smallest number of traces from which SR stays >= 90 %.

Leakage assessment (TVLA, Goodwill et al., NIST NIAT 2011): Welch's t-test
between two groups of traces, sample by sample. |t| > 4.5 means the two
groups are distinguishable with high confidence, hence the device leaks.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np

TVLA_THRESHOLD = 4.5


# --------------------------------------------------------------------------
# Leakage assessment
# --------------------------------------------------------------------------
def welch_t(group_a: np.ndarray, group_b: np.ndarray) -> np.ndarray:
    """Welch's t statistic per sample. Inputs (n_a, S) and (n_b, S)."""
    a = np.asarray(group_a, dtype=np.float64)
    b = np.asarray(group_b, dtype=np.float64)
    if a.shape[0] < 2 or b.shape[0] < 2:
        raise ValueError("each group needs at least 2 traces")
    var_a = a.var(axis=0, ddof=1)
    var_b = b.var(axis=0, ddof=1)
    denom = np.sqrt(var_a / a.shape[0] + var_b / b.shape[0])
    diff = a.mean(axis=0) - b.mean(axis=0)
    with np.errstate(divide="ignore", invalid="ignore"):
        return np.where(denom > 0, diff / denom, 0.0)


def tvla(traces: np.ndarray, group: np.ndarray, order: int = 1) -> np.ndarray:
    """Non-specific t-test between group == 0 and group == 1.

    order 1: compares the means.
    order 2: compares the variances, by testing the means of the squared
    traces centered on their own group mean (univariate second order, as in
    Schneider and Moradi, CHES 2015). A first-order masked design should
    pass at order 1 and fail at order 2.
    """
    group = np.asarray(group).astype(bool)
    a, b = traces[~group].astype(np.float64), traces[group].astype(np.float64)
    if order == 1:
        return welch_t(a, b)
    if order == 2:
        return welch_t((a - a.mean(axis=0)) ** 2, (b - b.mean(axis=0)) ** 2)
    raise ValueError("order must be 1 or 2")


# --------------------------------------------------------------------------
# Attack metrics, from the rank of the correct key byte
# --------------------------------------------------------------------------
def success_rate_full_key(ranks: np.ndarray) -> np.ndarray:
    """ranks (E, M, 16) -> (M,) fraction of experiments with all bytes ranked 0."""
    return np.mean(np.all(ranks == 0, axis=2), axis=0)


def success_rate_per_byte(ranks: np.ndarray) -> np.ndarray:
    """ranks (E, M, 16) -> (M,) fraction of (experiment, byte) pairs ranked 0."""
    return np.mean(ranks == 0, axis=(0, 2))


def guessing_entropy_bits(ranks: np.ndarray) -> np.ndarray:
    """ranks (E, M, 16) -> (M,) mean of log2(rank + 1) over experiments and bytes."""
    return np.mean(np.log2(ranks.astype(np.float64) + 1.0), axis=(0, 2))


def first_n_reaching(checkpoints: Sequence[int], values: np.ndarray,
                     threshold: float) -> int | None:
    """Smallest checkpoint from which `values` stays >= threshold until the end.

    'Stays' matters: a curve that touches 90 % once by luck and drops back
    must not count. None if the last value is below the threshold.
    """
    values = np.asarray(values)
    ok = values >= threshold
    if len(ok) == 0 or not ok[-1]:
        return None
    m = len(ok) - 1
    while m > 0 and ok[m - 1]:
        m -= 1
    return int(checkpoints[m])


@dataclass
class N90Estimate:
    value: int | None         # on all experiments
    ci_low: int | None        # 2.5 % bootstrap percentile
    ci_high: int | None       # 97.5 % bootstrap percentile
    unreached_fraction: float  # bootstrap samples where 90 % was never reached


def bootstrap_n_success(ranks: np.ndarray, checkpoints: Sequence[int], threshold: float = 0.9,
                        per_byte: bool = False, n_boot: int = 1000,
                        seed: int = 0) -> N90Estimate:
    """N90 and a 95 % confidence interval by resampling the experiments.

    With 100 experiments the SR curve itself is noisy (one experiment = 1 %),
    so a single N90 number would hide its own uncertainty.
    """
    sr_fn = success_rate_per_byte if per_byte else success_rate_full_key
    value = first_n_reaching(checkpoints, sr_fn(ranks), threshold)
    rng = np.random.default_rng(seed)
    n_exp = ranks.shape[0]
    samples = []
    for _ in range(n_boot):
        pick = rng.integers(0, n_exp, size=n_exp)
        samples.append(first_n_reaching(checkpoints, sr_fn(ranks[pick]), threshold))
    reached = [s for s in samples if s is not None]
    unreached = 1.0 - len(reached) / n_boot
    if not reached:
        return N90Estimate(value, None, None, unreached)
    # unreached samples count as +infinity for the upper percentile
    padded = np.array(reached + [np.inf] * (n_boot - len(reached)))
    low, high = np.percentile(padded, [2.5, 97.5])
    return N90Estimate(value, int(low), None if np.isinf(high) else int(high), unreached)
