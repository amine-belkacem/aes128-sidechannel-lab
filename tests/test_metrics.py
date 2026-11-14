"""Tests of the evaluation metrics (sca/metrics.py) and of the repeated
experiments (sca/evaluation.py). Expected values worked out by hand."""

import math

import numpy as np
import pytest

from sca import aes_ref, evaluation, leakage, metrics

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def close(obtained, expected, what, tol=1e-3):
    assert abs(obtained - expected) <= tol, f"ECHEC {what}: obtenu {obtained}, attendu {expected}"


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


# --------------------------------------------------------------------------
# Welch t-test and TVLA
# --------------------------------------------------------------------------
def test_welch_t_equal_variances():
    # A = 1 2 3, B = 4 5 6: means 2 and 5, sample variances 1 and 1
    # t = (2 - 5) / sqrt(1/3 + 1/3) = -3 / 0.8165 = -3.674
    t = metrics.welch_t(np.array([[1.0], [2.0], [3.0]]), np.array([[4.0], [5.0], [6.0]]))
    close(float(t[0]), -3.674, "t equal variances")


def test_welch_t_unequal_sizes_and_variances():
    # A = 0 2: mean 1, variance (1 + 1) / 1 = 2
    # B = 10 10 13 13: mean 11.5, variance 4 x 1.5^2 / 3 = 3
    # t = (1 - 11.5) / sqrt(2/2 + 3/4) = -10.5 / 1.3229 = -7.937
    t = metrics.welch_t(np.array([[0.0], [2.0]]), np.array([[10.0], [10.0], [13.0], [13.0]]))
    close(float(t[0]), -7.937, "t unequal variances")


def test_tvla_no_leak_stays_below_threshold():
    rng = np.random.default_rng(10)
    traces = rng.normal(size=(20_000, 11))
    group = rng.integers(0, 2, size=20_000)
    t = metrics.tvla(traces, group)
    assert np.abs(t).max() < metrics.TVLA_THRESHOLD, f"ECHEC no-leak max|t| = {np.abs(t).max():.2f}"


def test_tvla_detects_a_small_mean_difference():
    # a 0.1-sigma shift on 10 000 traces per group: expected t ~ 0.1 / sqrt(2/10000) = 7.1
    rng = np.random.default_rng(11)
    traces = rng.normal(size=(20_000, 3))
    group = np.repeat([0, 1], 10_000)
    traces[group == 1, 1] += 0.1
    t = metrics.tvla(traces, group)
    assert abs(t[1]) > metrics.TVLA_THRESHOLD, f"ECHEC leak not seen: t = {t[1]:.2f}"
    assert abs(t[0]) < metrics.TVLA_THRESHOLD and abs(t[2]) < metrics.TVLA_THRESHOLD


def test_second_order_sees_variance_but_first_order_does_not():
    # same mean, different variance: what a first-order masked design looks like
    rng = np.random.default_rng(12)
    a = rng.normal(0.0, 1.0, size=(20_000, 1))
    b = rng.normal(0.0, 1.5, size=(20_000, 1))
    traces = np.vstack([a, b])
    group = np.repeat([0, 1], 20_000)
    t1 = float(metrics.tvla(traces, group, order=1)[0])
    t2 = float(metrics.tvla(traces, group, order=2)[0])
    assert abs(t1) < metrics.TVLA_THRESHOLD, f"ECHEC order 1 should pass: t = {t1:.2f}"
    assert abs(t2) > metrics.TVLA_THRESHOLD, f"ECHEC order 2 should fail: t = {t2:.2f}"
    with pytest.raises(ValueError):
        metrics.tvla(traces, group, order=3)


# --------------------------------------------------------------------------
# Success rate, guessing entropy, N90
# --------------------------------------------------------------------------
def _toy_ranks():
    # 2 experiments, 2 checkpoints, 16 bytes; experiment 1 has byte 3 at rank 5
    # at the first checkpoint, everything else is ranked first
    ranks = np.zeros((2, 2, 16), dtype=np.int16)
    ranks[1, 0, 3] = 5
    return ranks


def test_success_rates_by_hand():
    ranks = _toy_ranks()
    # full key: checkpoint 0 -> 1 of 2 experiments complete, checkpoint 1 -> 2 of 2
    check(metrics.success_rate_full_key(ranks).tolist(), [0.5, 1.0], "SR full key")
    # per byte: checkpoint 0 -> 31 of 32 pairs = 0.96875
    check(metrics.success_rate_per_byte(ranks).tolist(), [0.96875, 1.0], "SR per byte")


def test_guessing_entropy_by_hand():
    # checkpoint 0: one rank 5 -> log2(6) = 2.585 bits, averaged over 32 pairs = 0.0808
    ge = metrics.guessing_entropy_bits(_toy_ranks())
    close(float(ge[0]), math.log2(6) / 32, "GE checkpoint 0", tol=1e-9)
    close(float(ge[1]), 0.0, "GE checkpoint 1", tol=1e-12)


def test_first_n_reaching_must_stay_above():
    cps = [10, 20, 40, 80]
    check(metrics.first_n_reaching(cps, np.array([0.5, 0.95, 0.92, 0.97]), 0.9), 20, "steady")
    # touches 0.9 at 10, drops, comes back at 40: the answer is 40, not 10
    check(metrics.first_n_reaching(cps, np.array([0.95, 0.5, 0.95, 0.99]), 0.9), 40, "dip")
    check(metrics.first_n_reaching(cps, np.array([0.1, 0.5, 0.95, 0.8]), 0.9), None, "unreached")


def test_bootstrap_on_trivial_ranks():
    ranks = np.zeros((50, 3, 16), dtype=np.int16)      # always successful
    est = metrics.bootstrap_n_success(ranks, [5, 10, 20], n_boot=100)
    check((est.value, est.ci_low, est.ci_high, est.unreached_fraction), (5, 5, 5, 0.0), "boot")
    never = np.ones((50, 3, 16), dtype=np.int16)        # never successful
    est = metrics.bootstrap_n_success(never, [5, 10, 20], n_boot=100)
    check((est.value, est.ci_low, est.unreached_fraction), (None, None, 1.0), "boot never")


# --------------------------------------------------------------------------
# Repeated experiments
# --------------------------------------------------------------------------
def _pool(n, seed):
    rng = np.random.default_rng(seed)
    pts = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    regs = leakage.model_registers(pts, KEY)
    return leakage.hamming_distance_traces(regs), regs[:, -1, :]


def test_experiments_find_the_key_and_are_reproducible():
    clean, ct = _pool(2000, seed=13)
    k10 = aes_ref.expand_key(list(KEY))[10]
    cps = [50, 1000, 1500]
    r1 = evaluation.run_cpa_experiments(clean, ct, k10, sigma=2.0, n_experiments=3,
                                        checkpoints=cps, seed=1)
    r2 = evaluation.run_cpa_experiments(clean, ct, k10, sigma=2.0, n_experiments=3,
                                        checkpoints=cps, seed=1)
    check(r1.shape, (3, 3, 16), "ranks shape")
    check(np.array_equal(r1, r2), True, "same seed, same ranks")
    # 1 500 traces at sigma 2 is about 3x what theory asks for one byte (~480)
    check(int(r1[:, -1, :].max()), 0, "all bytes ranked first at 1500 traces")
    # 50 traces is far too few: at least one byte must still be wrong
    assert r1[:, 0, :].max() > 0, "ECHEC 50 traces should not be enough"
    with pytest.raises(ValueError):
        evaluation.run_cpa_experiments(clean, ct, k10, 2.0, 1, [3000], seed=1)
