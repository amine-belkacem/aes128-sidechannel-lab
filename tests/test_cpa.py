"""Tests of the CPA attack (sca/cpa.py) on synthetic traces from the Python model.

No HDL here: the traces come from sca.leakage.model_registers, so these tests
check the attack logic on its own. The end-to-end run on GHDL traces is in
scripts/m2_first_attack.py.
"""

import numpy as np
import pytest

from sca import aes_ref, cpa, leakage

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def test_register_byte_mapping_matches_shift_rows():
    # By hand: j = 0 (row 0, col 0) -> 0 ; j = 1 (row 1, col 0) -> 1 + 4*1 = 5 ;
    # j = 13 (row 1, col 3) -> 1 + 4*((3+1)%4) = 1
    check(int(cpa.REGISTER_BYTE_OF[0]), 0, "p(0)")
    check(int(cpa.REGISTER_BYTE_OF[1]), 5, "p(1)")
    check(int(cpa.REGISTER_BYTE_OF[13]), 1, "p(13)")
    # and for all j: ShiftRows applied to the identity gives new[j] = old[p(j)] = p(j)
    check(cpa.REGISTER_BYTE_OF.tolist(), aes_ref.shift_rows(list(range(16))), "p = ShiftRows(id)")


def test_hypothesis_of_true_key_equals_real_flips():
    rng = np.random.default_rng(3)
    pts = rng.integers(0, 256, size=(50, 16), dtype=np.uint8)
    regs = leakage.model_registers(pts, KEY)
    k10 = aes_ref.expand_key(list(KEY))[10]
    s9, c = regs[:, 10, :], regs[:, 11, :]
    for j in range(16):
        p = cpa.REGISTER_BYTE_OF[j]
        real = leakage.HW8[s9[:, p] ^ c[:, p]]
        predicted = cpa.last_round_hypotheses(c, j)[:, k10[j]]
        check(predicted.tolist(), real.tolist(), f"hypothesis byte {j}")


def test_accumulator_matches_numpy_corrcoef():
    rng = np.random.default_rng(4)
    h = rng.integers(0, 9, size=(500, 256)).astype(float)
    t = rng.normal(size=(500, 3)) + 0.5 * h[:, :3]
    acc = cpa.CpaAccumulator(3)
    acc.update(h[:123], t[:123])          # in two chunks on purpose
    acc.update(h[123:], t[123:])
    rho = acc.correlation()
    for g in (0, 1, 2, 255):
        for s in range(3):
            ref = np.corrcoef(h[:, g], t[:, s])[0, 1]
            assert abs(rho[g, s] - ref) < 1e-9, f"ECHEC rho[{g},{s}]: obtenu {rho[g, s]}, attendu {ref}"


def test_key_rank():
    scores = np.array([0.1, 0.5, 0.3, 0.5])
    check(cpa.key_rank(scores, 1), 1, "rank with a tie")   # 0.5 tied with index 3
    check(cpa.key_rank(scores, 2), 2, "rank of 0.3")
    check(cpa.key_rank(np.array([0.9, 0.1]), 0), 0, "rank of the best")


def _synthetic_traces(n, sigma, seed):
    rng = np.random.default_rng(seed)
    pts = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    regs = leakage.model_registers(pts, KEY)
    traces = leakage.add_gaussian_noise(leakage.hamming_distance_traces(regs), sigma, rng)
    return traces, regs[:, -1, :]


def test_cpa_recovers_the_master_key():
    traces, ct = _synthetic_traces(n=3000, sigma=2.0, seed=5)
    result = cpa.cpa_last_round(traces, ct)
    check(bytes(result.last_round_key()).hex(), "d014f9a8c9ee2589e13f0cc8b6630ca6", "K10")
    check(bytes(result.master_key()).hex(), KEY.hex(), "master key")


def test_cpa_fails_without_leakage():
    # Negative control: same ciphertexts, but traces that are pure noise.
    _, ct = _synthetic_traces(n=3000, sigma=0.0, seed=6)
    noise = np.random.default_rng(7).normal(size=(3000, 11))
    result = cpa.cpa_last_round(noise, ct)
    k10 = aes_ref.expand_key(list(KEY))[10]
    found = sum(int(g == k) for g, k in zip(result.best_guess, k10))
    # by chance each byte is right with probability 1/256: expected 16/256 = 0.06 bytes
    assert found <= 2, f"ECHEC noise-only attack found {found} key bytes, attendu <= 2"


def test_cpa_rejects_bad_input():
    traces, ct = _synthetic_traces(n=10, sigma=0.0, seed=8)
    with pytest.raises(ValueError):
        cpa.cpa_last_round(traces, ct[:5])
    with pytest.raises(ValueError):
        cpa.cpa_last_round(traces, ct, checkpoints=[1])
