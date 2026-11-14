"""Tests of the two-byte CPA (sca/pairwise.py)."""

import numpy as np
import pytest

from sca import cpa, pairwise
from sca.leakage import HW8

KEY = bytes.fromhex("ca08070605040302010a0b0c0d0e0f10")
PAIRS = [(0, 4), (5, 9), (10, 14), (3, 15), (8, 12), (1, 13), (2, 6), (7, 11)]


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def test_pair_hypothesis_by_hand():
    # P = 0: guesses (00, 01) -> SBOX(00) ^ SBOX(01) = 63 ^ 7c = 1f = 0001 1111 -> 5
    #        guesses (00, 00) -> 63 ^ 63 = 0 -> 0
    #        guesses (01, 00) -> 7c ^ 63 = 1f -> 5 (the model is symmetric in value)
    pt = np.zeros((1, 16), dtype=np.uint8)
    h = pairwise.pair_hypotheses(pt, 0, 1)
    check(h.shape, (1, 65536), "shape")
    check(int(h[0, pairwise.pair_index(0x00, 0x01)]), 5, "h(00,01)")
    check(int(h[0, pairwise.pair_index(0x00, 0x00)]), 0, "h(00,00)")
    check(int(h[0, pairwise.pair_index(0x01, 0x00)]), 5, "h(01,00)")
    with pytest.raises(ValueError):
        pairwise.pair_hypotheses(pt, 3, 3)


def test_pair_index():
    check(pairwise.pair_index(0xCA, 0x08), 0xCA * 256 + 0x08, "index")


def test_accumulator_matches_numpy_on_a_few_columns():
    rng = np.random.default_rng(1)
    pt = rng.integers(0, 256, size=(700, 16), dtype=np.uint8)
    hyp = pairwise.pair_hypotheses(pt, 2, 6)
    t = rng.normal(size=(700, 2)) + 0.3 * hyp[:, [5, 40000]]
    acc = pairwise.PairCpaAccumulator(2)
    acc.update(hyp[:300], t[:300])
    acc.update(hyp[300:], t[300:])          # two calls and several chunks inside
    s = acc.scores()
    for g in (5, 40000, 123):
        ref = max(abs(np.corrcoef(hyp[:, g], t[:, k])[0, 1]) for k in range(2))
        assert abs(s[g] - ref) < 1e-5, f"ECHEC score[{g}]: obtenu {s[g]}, attendu {ref}"


def test_greedy_pair_selection_by_hand():
    m = np.zeros((16, 16))
    def put(a, b, v):
        m[a, b] = m[b, a] = v
    # (0,1) strongest; (0,2) and (1,2) are then blocked because 0 and 1 are used;
    # (2,3) is taken next. Remaining bytes pair up in index order (all zero).
    put(0, 1, 0.9); put(0, 2, 0.8); put(1, 2, 0.7); put(2, 3, 0.6)
    pairs = pairwise.select_disjoint_pairs(m)
    check(pairs[:2], [(0, 1), (2, 3)], "first two pairs")
    check(sorted(b for p in pairs for b in p), list(range(16)), "each byte exactly once")


def test_pair_attack_recovers_the_key_on_synthetic_traces():
    rng = np.random.default_rng(2)
    n = 800
    pt = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    s = cpa.SBOX[pt ^ np.frombuffer(KEY, dtype=np.uint8)[None, :]]
    # one sample per pair: the HD of that pair plus Gaussian noise of sigma 2
    traces = np.stack([HW8[s[:, a] ^ s[:, b]] for a, b in PAIRS], axis=1).astype(float)
    traces += rng.normal(0, 2.0, size=traces.shape)
    windows = [(i, i + 1) for i in range(len(PAIRS))]
    ranks = pairwise.run_pair_experiments(traces, pt, PAIRS, windows, KEY, n_experiments=2,
                                          checkpoints=[20, 600], seed=3)
    check(ranks.shape, (2, 2, 8), "ranks shape")
    check(int(ranks[:, -1, :].max()), 0, "all pairs ranked first at 600 traces")
    assert ranks[:, 0, :].max() > 0, "ECHEC 20 traces should not be enough"
