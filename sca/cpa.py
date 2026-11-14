"""Correlation power analysis (CPA) on the last AES round.

Why the last round: in an iterative core the state register goes from the
round-9 state S9 to the ciphertext C on the last edge. For ciphertext byte j:

    C[j] = SBOX(S9[p]) ^ K10[j]     with p the byte that ShiftRows moves to j

so S9[p] = INV_SBOX(C[j] ^ K10[j]). Guessing one byte k of the last round key
is enough to predict how many bits of register byte p flip on that edge:

    h(k) = HW( INV_SBOX(C[j] ^ k) ^ C[p] )

For each of the 256 guesses I correlate h(k) with the measured traces
(Pearson). The right guess is the one whose prediction matches the leakage,
so its correlation stands out. 16 independent attacks of 256 guesses each,
instead of 2^128 for brute force.

The correlation is accumulated with running sums, so the result after the
first n traces is available for any n without recomputing from scratch.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

import numpy as np

from sca import aes_ref
from sca.leakage import HW8

BLOCK_BYTES = aes_ref.BLOCK_BYTES
NUM_GUESSES = 256
INV_SBOX = np.array(aes_ref.INV_SBOX, dtype=np.uint8)

# For ciphertext byte j = row + 4*col, the register byte that held the matching
# S9 byte is row + 4*((col + row) % 4) (ShiftRows, FIPS-197 section 5.1.2).
REGISTER_BYTE_OF = np.array([r + 4 * ((c + r) % 4) for c in range(4) for r in range(4)],
                            dtype=np.intp)


def last_round_hypotheses(ciphertexts: np.ndarray, byte_index: int) -> np.ndarray:
    """Predicted Hamming distance of register byte p, for all 256 guesses of K10[j].

    ciphertexts: (N, 16) uint8. Returns (N, 256) uint8.
    """
    if not 0 <= byte_index < BLOCK_BYTES:
        raise ValueError(f"byte_index must be in 0..15, got {byte_index}")
    c_j = ciphertexts[:, byte_index].astype(np.uint8)[:, None]
    c_p = ciphertexts[:, REGISTER_BYTE_OF[byte_index]].astype(np.uint8)[:, None]
    guesses = np.arange(NUM_GUESSES, dtype=np.uint8)[None, :]
    return HW8[INV_SBOX[c_j ^ guesses] ^ c_p]


SBOX = np.array(aes_ref.SBOX, dtype=np.uint8)


# --------------------------------------------------------------------------
# Leakage models. Each one maps (inputs, byte index) to (N, 256) predictions.
# "inputs" are the ciphertexts for last-round models and the plaintexts for
# first-round models. The `round_key` attribute says which round key the
# 256 guesses are bytes of (10 = last round key, 0 = cipher key).
# --------------------------------------------------------------------------
def _guesses() -> np.ndarray:
    return np.arange(NUM_GUESSES, dtype=np.uint8)[None, :]


def hyp_last_round_hd(ciphertexts: np.ndarray, j: int) -> np.ndarray:
    """HD of register byte p from S9 to C (the V0 model, 128-bit register)."""
    return last_round_hypotheses(ciphertexts, j)


def hyp_last_round_sbox_in_hw(ciphertexts: np.ndarray, j: int) -> np.ndarray:
    """HW of the last-round S-box input S9[p] = INV_SBOX(C[j] ^ k)."""
    return HW8[INV_SBOX[ciphertexts[:, j][:, None] ^ _guesses()]]


def hyp_last_round_hd_same_byte(ciphertexts: np.ndarray, j: int) -> np.ndarray:
    """HD between S9[p] and C[j], i.e. a register indexed after ShiftRows."""
    c_j = ciphertexts[:, j][:, None]
    return HW8[INV_SBOX[c_j ^ _guesses()] ^ c_j]


def hyp_first_round_sbox_out_hw(plaintexts: np.ndarray, j: int) -> np.ndarray:
    """HW of the first-round S-box output SBOX(P[j] ^ k)."""
    return HW8[SBOX[plaintexts[:, j][:, None] ^ _guesses()]]


def hyp_first_round_hd(plaintexts: np.ndarray, j: int) -> np.ndarray:
    """HD between the first-round S-box input P[j] ^ k and its output."""
    x = plaintexts[:, j][:, None] ^ _guesses()
    return HW8[x ^ SBOX[x]]


def hyp_load_hw(x: np.ndarray, j: int) -> np.ndarray:
    """Load edge: HW(x[j] ^ k) with x = previous register content ^ plaintext.

    The register goes from the previous ciphertext C' to P ^ K, so it flips
    HW(C' ^ P ^ K) bits. The model is linear in k: the complement guess
    gives exactly -rho, so this model needs a signed score (see
    evaluation.run_cpa_experiments(signed=True)). Not in LEAKAGE_MODELS.
    """
    return HW8[x[:, j][:, None] ^ _guesses()]


hyp_last_round_hd.round_key = 10
hyp_last_round_sbox_in_hw.round_key = 10
hyp_last_round_hd_same_byte.round_key = 10
hyp_first_round_sbox_out_hw.round_key = 0
hyp_first_round_hd.round_key = 0
hyp_load_hw.round_key = 0

LEAKAGE_MODELS = {
    "last round, HD(S9[p], C[p])": hyp_last_round_hd,
    "last round, HW(S9[p])": hyp_last_round_sbox_in_hw,
    "last round, HD(S9[p], C[j])": hyp_last_round_hd_same_byte,
    "first round, HW(SBOX(P ^ K))": hyp_first_round_sbox_out_hw,
    "first round, HD(P ^ K, SBOX(P ^ K))": hyp_first_round_hd,
}


def master_key_from_guess(round_key_bytes, round_key_index: int) -> list:
    """Recovered round-key bytes -> cipher key (inverts the schedule if needed)."""
    key = [int(b) for b in round_key_bytes]
    if round_key_index == 0:
        return key
    if round_key_index == 10:
        return aes_ref.master_key_from_last_round_key(key)
    raise ValueError("only round keys 0 and 10 are supported")


class CpaAccumulator:
    """Pearson correlation between 256 predictions and S trace samples,
    computed from running sums (one pass over the traces)."""

    def __init__(self, num_samples: int):
        self.n = 0
        self.sum_t = np.zeros(num_samples)
        self.sum_t2 = np.zeros(num_samples)
        self.sum_h = np.zeros(NUM_GUESSES)
        self.sum_h2 = np.zeros(NUM_GUESSES)
        self.sum_ht = np.zeros((NUM_GUESSES, num_samples))

    def update(self, hypotheses: np.ndarray, traces: np.ndarray) -> None:
        h = hypotheses.astype(np.float64)
        t = traces.astype(np.float64)
        if h.shape[0] != t.shape[0]:
            raise ValueError("hypotheses and traces must have the same number of rows")
        self.n += t.shape[0]
        self.sum_t += t.sum(axis=0)
        self.sum_t2 += (t * t).sum(axis=0)
        self.sum_h += h.sum(axis=0)
        self.sum_h2 += (h * h).sum(axis=0)
        self.sum_ht += h.T @ t

    def correlation(self) -> np.ndarray:
        """(256, S) correlation matrix. A constant column gives 0, not NaN."""
        n = self.n
        if n < 2:
            raise ValueError("need at least 2 traces")
        cov = n * self.sum_ht - np.outer(self.sum_h, self.sum_t)
        var_h = n * self.sum_h2 - self.sum_h ** 2
        var_t = n * self.sum_t2 - self.sum_t ** 2
        denom = np.sqrt(np.outer(var_h, var_t))
        with np.errstate(divide="ignore", invalid="ignore"):
            rho = np.where(denom > 0, cov / denom, 0.0)
        return rho


@dataclass
class CpaResult:
    correlation: np.ndarray        # (16, 256, S) after all traces
    checkpoints: np.ndarray        # (M,) numbers of traces at which history is taken
    history: np.ndarray            # (M, 16, 256) max |rho| over samples, per guess
    best_guess: np.ndarray         # (16,) uint8, recovered K10 bytes

    def last_round_key(self) -> list:
        return [int(b) for b in self.best_guess]

    def master_key(self) -> list:
        return aes_ref.master_key_from_last_round_key(self.last_round_key())


def cpa_last_round(traces: np.ndarray, ciphertexts: np.ndarray,
                   checkpoints: Sequence[int] | None = None,
                   byte_indices: Sequence[int] = range(BLOCK_BYTES)) -> CpaResult:
    """Run the 16 byte attacks. traces: (N, S), ciphertexts: (N, 16)."""
    traces = np.asarray(traces)
    if traces.ndim != 2 or ciphertexts.shape != (traces.shape[0], BLOCK_BYTES):
        raise ValueError("traces must be (N, S) and ciphertexts (N, 16)")
    n_total, n_samples = traces.shape
    if checkpoints is None:
        checkpoints = [n_total]
    checkpoints = np.array(sorted(set(int(c) for c in checkpoints)), dtype=int)
    if checkpoints[0] < 2 or checkpoints[-1] > n_total:
        raise ValueError(f"checkpoints must lie in 2..{n_total}")

    correlation = np.zeros((BLOCK_BYTES, NUM_GUESSES, n_samples))
    history = np.zeros((len(checkpoints), BLOCK_BYTES, NUM_GUESSES))
    for j in byte_indices:
        hyp = last_round_hypotheses(ciphertexts, j)
        acc = CpaAccumulator(n_samples)
        done = 0
        for m, stop in enumerate(checkpoints):
            acc.update(hyp[done:stop], traces[done:stop])
            done = stop
            history[m, j] = np.abs(acc.correlation()).max(axis=1)
        correlation[j] = acc.correlation()
    best = np.abs(correlation).max(axis=2).argmax(axis=1).astype(np.uint8)
    return CpaResult(correlation, checkpoints, history, best)


def key_rank(scores: np.ndarray, correct: int) -> int:
    """Rank of the correct guess (0 = best). Ties count against the attacker."""
    return int(np.sum(scores >= scores[correct])) - 1
