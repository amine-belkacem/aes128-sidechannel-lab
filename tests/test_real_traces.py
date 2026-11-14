"""Tests of the REASSURE loader and of the extra leakage models.

The real files are not in the repository, so the loader is tested on small
synthetic .mat files written with the same structure.
"""

import numpy as np
import pytest

from sca import aes_ref, cpa, evaluation, reassure

KEY = bytes.fromhex("ca08070605040302010a0b0c0d0e0f10")   # key stored in the REASSURE files


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def _write_mat(path, n=50, corrupt_row=None, seed=0):
    import scipy.io as sio

    rng = np.random.default_rng(seed)
    pt = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    ct = np.array([aes_ref.encrypt_block(list(p), list(KEY)) for p in pt], dtype=np.uint8)
    if corrupt_row is not None:
        ct[corrupt_row, 0] ^= 0x01
    data = {"Queries": np.array([[n]], dtype=np.int32),
            "traces": rng.integers(-100, 100, size=(n, 30), dtype=np.int16),
            "key": np.frombuffer(KEY, dtype=np.uint8)[None, :],
            "pt": pt, "ct": ct}
    sio.savemat(str(path), {"data": data})
    return pt, ct


def test_loader_reads_and_checks(tmp_path):
    pt, ct = _write_mat(tmp_path / "ok.mat")
    rt = reassure.load_file(tmp_path / "ok.mat")
    check(rt.key.hex(), KEY.hex(), "key")
    check(rt.plaintexts.tolist(), pt.tolist(), "plaintexts")
    check(rt.traces.shape, (50, 30), "traces shape")
    check(rt.traces.dtype, np.dtype(np.int16), "traces dtype")


def test_loader_rejects_a_wrong_ciphertext(tmp_path):
    _write_mat(tmp_path / "bad.mat", corrupt_row=17)
    with pytest.raises(ValueError, match="ECHEC 1 ciphertexts do not match.*row 17"):
        reassure.load_file(tmp_path / "bad.mat")


def test_load_files_concatenates(tmp_path):
    _write_mat(tmp_path / "a.mat", n=20, seed=1)
    _write_mat(tmp_path / "b.mat", n=30, seed=2)
    rt = reassure.load_files([tmp_path / "a.mat", tmp_path / "b.mat"])
    check(len(rt), 50, "concatenated length")


def test_first_round_models_by_hand():
    # P[0] = 0x00, guess k = 0x01: SBOX(0x01) = 0x7c = 0111 1100 -> HW 5
    # HD model: (P ^ k) ^ SBOX(P ^ k) = 0x01 ^ 0x7c = 0x7d = 0111 1101 -> 6
    pt = np.zeros((1, 16), dtype=np.uint8)
    check(int(cpa.hyp_first_round_sbox_out_hw(pt, 0)[0, 0x01]), 5, "HW(SBOX(01))")
    check(int(cpa.hyp_first_round_hd(pt, 0)[0, 0x01]), 6, "HD(01, SBOX(01))")
    # guess 0x00: SBOX(0x00) = 0x63 = 0110 0011 -> HW 4, HD(00, 63) = 4
    check(int(cpa.hyp_first_round_sbox_out_hw(pt, 0)[0, 0x00]), 4, "HW(SBOX(00))")
    check(int(cpa.hyp_first_round_hd(pt, 0)[0, 0x00]), 4, "HD(00, SBOX(00))")


def test_last_round_sbox_input_model_by_hand():
    # C[j] = 0x63, guess 0x00: INV_SBOX(0x63) = 0x00 -> HW 0 ; guess 0x63 -> INV_SBOX(0) = 0x52 -> HW 3
    ct = np.full((1, 16), 0x63, dtype=np.uint8)
    check(int(cpa.hyp_last_round_sbox_in_hw(ct, 5)[0, 0x00]), 0, "HW(INV_SBOX(63))")
    check(int(cpa.hyp_last_round_sbox_in_hw(ct, 5)[0, 0x63]), 3, "HW(INV_SBOX(00))")


def test_master_key_from_guess():
    k10 = aes_ref.expand_key(list(KEY))[10]
    check(bytes(cpa.master_key_from_guess(k10, 10)).hex(), KEY.hex(), "from K10")
    check(bytes(cpa.master_key_from_guess(list(KEY), 0)).hex(), KEY.hex(), "from K0")
    with pytest.raises(ValueError):
        cpa.master_key_from_guess(list(KEY), 5)


def test_first_round_attack_on_synthetic_hw_leakage():
    # traces = HW of the 16 first-round S-box outputs + noise: the first-round
    # model must recover the cipher key, through the generic experiment runner
    rng = np.random.default_rng(21)
    n = 3000
    pt = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    sbox_out = cpa.SBOX[pt ^ np.frombuffer(KEY, dtype=np.uint8)[None, :]]
    leak = cpa.HW8[sbox_out].sum(axis=1, dtype=np.int32)[:, None] + rng.normal(0, 2, size=(n, 1))
    ranks = evaluation.run_cpa_experiments(leak, pt, list(KEY), sigma=0.0, n_experiments=2,
                                           checkpoints=[2500], seed=3,
                                           hypothesis_fn=cpa.hyp_first_round_sbox_out_hw)
    check(int(ranks.max()), 0, "every byte ranked first")
