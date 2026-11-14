"""Two-byte CPA: Hamming distance between two S-box outputs.

Why this exists: on the REASSURE FPGA traces (32-bit datapath), the
single-byte models of sca/cpa.py barely work, because each 8-bit lane of the
32-bit register receives four S-box outputs one after the other. What
dissipates is the flip from one S-box output to the next one in the same
lane, which depends on TWO key bytes:

    h(ka, kb) = HW( SBOX(P[a] ^ ka) ^ SBOX(P[b] ^ kb) )

So the attack guesses the pair: 65 536 hypotheses instead of 256, but with a
correlation 4 to 7 times stronger, which more than pays for it.

Hypothesis index convention: ka * 256 + kb.
"""

from __future__ import annotations

from typing import Sequence

import numpy as np

from sca.cpa import SBOX
from sca.leakage import HW8

NUM_PAIR_GUESSES = 256 * 256
_GUESSES = np.arange(256, dtype=np.uint8)
CHUNK = 256          # traces per matrix product, bounds memory (256 x 65 536 floats)


def pair_hypotheses(plaintexts: np.ndarray, a: int, b: int) -> np.ndarray:
    """(N, 65 536) uint8 predictions HW(SBOX(P[a]^ka) ^ SBOX(P[b]^kb))."""
    if a == b or not (0 <= a < 16 and 0 <= b < 16):
        raise ValueError(f"need two different byte indices in 0..15, got {a}, {b}")
    sa = SBOX[plaintexts[:, a][:, None] ^ _GUESSES[None, :]]       # (N, 256)
    sb = SBOX[plaintexts[:, b][:, None] ^ _GUESSES[None, :]]
    return HW8[sa[:, :, None] ^ sb[:, None, :]].reshape(len(plaintexts), NUM_PAIR_GUESSES)


def pair_index(ka: int, kb: int) -> int:
    return int(ka) * 256 + int(kb)


class PairCpaAccumulator:
    """Running-sum Pearson correlation for 65 536 hypotheses.

    Same maths as sca.cpa.CpaAccumulator. The products are done in float32
    by chunks of CHUNK traces (a float64 hypothesis matrix would need 512 MB
    for 1 000 traces) and accumulated in float64. The caller centers the
    traces on a reference mean first, to keep the sums small.
    """

    def __init__(self, num_samples: int):
        self.n = 0
        self.sum_t = np.zeros(num_samples)
        self.sum_t2 = np.zeros(num_samples)
        self.sum_h = np.zeros(NUM_PAIR_GUESSES)
        self.sum_h2 = np.zeros(NUM_PAIR_GUESSES)
        self.sum_ht = np.zeros((NUM_PAIR_GUESSES, num_samples))

    def update(self, hypotheses: np.ndarray, traces: np.ndarray) -> None:
        if hypotheses.shape[0] != traces.shape[0]:
            raise ValueError("hypotheses and traces must have the same number of rows")
        for start in range(0, traces.shape[0], CHUNK):
            h = hypotheses[start:start + CHUNK].astype(np.float32)
            t = traces[start:start + CHUNK].astype(np.float32)
            self.n += t.shape[0]
            self.sum_t += t.sum(axis=0, dtype=np.float64)
            self.sum_t2 += (t.astype(np.float64) ** 2).sum(axis=0)
            self.sum_h += h.sum(axis=0, dtype=np.float64)
            self.sum_h2 += (h * h).sum(axis=0, dtype=np.float64)
            self.sum_ht += (h.T @ t).astype(np.float64)

    def scores(self) -> np.ndarray:
        """(65 536,) max |rho| over the samples."""
        n = self.n
        if n < 2:
            raise ValueError("need at least 2 traces")
        cov = n * self.sum_ht - np.outer(self.sum_h, self.sum_t)
        var_h = n * self.sum_h2 - self.sum_h ** 2
        var_t = n * self.sum_t2 - self.sum_t ** 2
        denom = np.sqrt(np.outer(var_h, var_t))
        with np.errstate(divide="ignore", invalid="ignore"):
            rho = np.where(denom > 0, cov / denom, 0.0)
        return np.abs(rho).max(axis=1)


def select_disjoint_pairs(strength: np.ndarray) -> list[tuple[int, int]]:
    """Greedy cover of the 16 bytes by 8 disjoint pairs, strongest first.

    strength: (16, 16) symmetric matrix of |rho| measured with the known key.
    """
    if strength.shape != (16, 16):
        raise ValueError("strength must be 16 x 16")
    candidates = sorted(((strength[a, b], a, b) for a in range(16) for b in range(a + 1, 16)),
                        reverse=True)
    used, pairs = set(), []
    for _, a, b in candidates:
        if a not in used and b not in used:
            pairs.append((a, b))
            used.update((a, b))
    return pairs


def run_pair_experiments(traces: np.ndarray, plaintexts: np.ndarray,
                         pairs: Sequence[tuple[int, int]],
                         windows: Sequence[tuple[int, int]], key: bytes,
                         n_experiments: int, checkpoints: Sequence[int],
                         seed: int) -> np.ndarray:
    """Ranks (E, M, len(pairs)) of the correct (ka, kb) among 65 536.

    Each experiment draws its own traces (no replacement inside one
    experiment); all pairs of one experiment see the same traces.
    windows[i] = (first, last + 1) sample of pair i.
    """
    checkpoints = np.asarray(checkpoints, dtype=int)
    n_max = int(checkpoints[-1])
    if n_max > traces.shape[0]:
        raise ValueError("largest checkpoint exceeds the number of traces")
    reference = traces.mean(axis=0, dtype=np.float64)         # no key needed
    ranks = np.zeros((n_experiments, len(checkpoints), len(pairs)), dtype=np.int32)
    for e in range(n_experiments):
        rng = np.random.default_rng([seed, e])
        idx = rng.choice(traces.shape[0], size=n_max, replace=False)
        pts = plaintexts[idx]
        for i, ((a, b), (w0, w1)) in enumerate(zip(pairs, windows)):
            t = traces[idx, w0:w1].astype(np.float64) - reference[w0:w1]
            hyp = pair_hypotheses(pts, a, b)
            correct = pair_index(key[a], key[b])
            acc = PairCpaAccumulator(w1 - w0)
            done = 0
            for m, stop in enumerate(checkpoints):
                acc.update(hyp[done:stop], t[done:stop])
                done = stop
                s = acc.scores()
                ranks[e, m, i] = int(np.sum(s >= s[correct])) - 1
    return ranks
