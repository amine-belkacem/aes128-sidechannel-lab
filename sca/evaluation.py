"""Repeated CPA experiments on a pool of simulated traces.

One experiment = draw n_max traces from the pool (without replacement), add
fresh Gaussian noise, run the CPA, and record the rank of the correct key
byte at each checkpoint. Repeating that E times gives the success rate and
the guessing entropy as functions of the number of traces.

Performance note: the loop runs byte by byte. For one byte, the 256
predictions of the whole pool are computed once and reused by all
experiments; each experiment regenerates its own trace subset and noise from
a seed, so the 16 bytes of one experiment see exactly the same traces.
"""

from __future__ import annotations

from typing import Sequence

import numpy as np

from sca import cpa


def experiment_rng(seed: int, sigma_index: int, experiment: int) -> np.random.Generator:
    return np.random.default_rng([seed, sigma_index, experiment])


def run_cpa_experiments(clean_traces: np.ndarray, ciphertexts: np.ndarray, k10: Sequence[int],
                        sigma: float, n_experiments: int, checkpoints: Sequence[int],
                        seed: int, sigma_index: int = 0,
                        samples: Sequence[int] | None = None,
                        hypothesis_fn=cpa.last_round_hypotheses,
                        signed: bool = False) -> np.ndarray:
    """Return ranks of shape (n_experiments, len(checkpoints), 16), dtype int16.

    clean_traces: (P, S) traces of the pool (noise-free for simulation, or
    real measurements with sigma = 0); ciphertexts: (P, 16) inputs of the
    leakage model (plaintexts for a first-round model); k10: the correct
    bytes of the round key the model targets.
    samples: trace samples given to the attack (default: all of them).
    signed: score each guess by its largest positive correlation instead of
    its largest |rho|; needed for linear models such as cpa.hyp_load_hw.
    """
    checkpoints = np.asarray(checkpoints, dtype=int)
    n_pool = clean_traces.shape[0]
    n_max = int(checkpoints[-1])
    if n_max > n_pool:
        raise ValueError(f"the largest checkpoint ({n_max}) exceeds the pool size ({n_pool})")
    if samples is not None:
        clean_traces = clean_traces[:, list(samples)]
    n_samples = clean_traces.shape[1]

    ranks = np.zeros((n_experiments, len(checkpoints), 16), dtype=np.int16)
    for j in range(16):
        hyp_pool = hypothesis_fn(ciphertexts, j)
        for e in range(n_experiments):
            rng = experiment_rng(seed, sigma_index, e)
            idx = rng.choice(n_pool, size=n_max, replace=False)
            noise = rng.normal(0.0, sigma, size=(n_max, n_samples)) if sigma > 0 else 0.0
            traces = clean_traces[idx] + noise if sigma > 0 else clean_traces[idx]
            hyp = hyp_pool[idx]
            acc = cpa.CpaAccumulator(n_samples)
            done = 0
            for m, stop in enumerate(checkpoints):
                acc.update(hyp[done:stop], traces[done:stop])
                done = stop
                rho = acc.correlation()
                scores = (rho if signed else np.abs(rho)).max(axis=1)
                ranks[e, m, j] = cpa.key_rank(scores, k10[j])
    return ranks
