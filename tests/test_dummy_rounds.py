"""Tests of sca/dummy_rounds.py (variant V1, random dummy rounds)."""

import numpy as np
import pytest

from sca import aes_ref, cpa, dummy_rounds as dr, evaluation

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")        # FIPS-197 C.1
PT = bytes.fromhex("00112233445566778899aabbccddeeff")
CT = "69c4e0d86a7b0430d8cdb78070b4c55a"


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def close(obtained, expected, what, tol=1e-12):
    assert abs(obtained - expected) < tol, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


@pytest.mark.parametrize("placement", dr.PLACEMENTS)
@pytest.mark.parametrize("d", [0, 1, 3, 8])
def test_distributions_sum_to_one(placement, d):
    for k in (1, 6, 11):
        p = dr.operation_slot_distribution(placement, d, k)
        close(float(p.sum()), 1.0, f"{placement} D={d} k={k} sum")
        check(float(p[0]), 0.0, "slot 0 is the start edge")


def test_random_start_by_hand():
    # D = 3: delta in {0,1,2,3}; round 10 (k = 11) at slot delta + 11 -> slots 11..14, 1/4 each
    p = dr.operation_slot_distribution("random_start", 3, 11)
    check(np.flatnonzero(p).tolist(), [11, 12, 13, 14], "slots of round 10")
    close(float(p[12]), 0.25, "p(slot 12)")
    f = dr.spread_factors(dr.operation_slot_distribution("random_start", 15, 11))
    close(f.single_slot, 256.0, "single slot factor, D = 15 (16^2)", 1e-9)
    close(f.weighted, 16.0, "weighted factor, D = 15", 1e-9)


def test_uniform_by_hand():
    # D = 1, 12 slots: round 10 is at slot 11 only if the single dummy is last: 1/12
    p = dr.operation_slot_distribution("uniform", 1, 11)
    close(float(p[11]), 1 / 12, "p(slot 11)")
    close(float(p[12]), 11 / 12, "p(slot 12)")


def test_coin_by_hand():
    # D = 1: round 10 lands at slot 11 only if the coin says "real" 11 times in a row
    p = dr.operation_slot_distribution("coin", 1, 11)
    close(float(p[11]), 2.0 ** -11, "p(slot 11)")
    # the load is at slot 1 (first coin real) or slot 2 (first coin dummy)
    p1 = dr.operation_slot_distribution("coin", 1, 1)
    close(float(p1[1]), 0.5, "load at slot 1")
    close(float(p1[2]), 0.5, "load at slot 2")
    with pytest.raises(ValueError):
        dr.operation_slot_distribution("shuffle", 1, 1)


def test_model_block_fips_vector_and_slots():
    # D = 3, delay byte 5 -> delta = 5 mod 4 = 1: slot 1 dummy, slot 2 load, slots 3..12 rounds
    regs = dr.reset_registers()
    rnd = bytes(range(32))
    flips, ct = dr.model_block(regs, PT, KEY, rnd, 5, 3)
    check(bytes(ct).hex(), CT, "ciphertext")
    check(len(flips), 3 + 12, "edges")
    s = dr.REGISTERS.index
    check(flips[1][s("state_reg")], 0, "slot 1 dummy: state_reg holds")
    check(flips[1][s("key_reg")], 0, "slot 1 dummy: key_reg holds")
    # load: state goes from 0 (reset) to PT ^ KEY = 00102030...f0 -> HW of
    # 00 10 20 30 40 50 60 70 80 90 a0 b0 c0 d0 e0 f0 = 0+1+1+2+1+2+2+3+1+2+2+3+2+3+3+4 = 32
    check(flips[2][s("state_reg")], 32, "load slot: HW(PT ^ KEY)")
    check(flips[2][s("key_reg")], 0, "load slot: key_reg holds")
    assert flips[2][s("dkey_reg")] > 0, "ECHEC load slot: the dummy key must keep running"
    # start edge: pt_reg 0 -> PT, HW(00112233445566778899aabbccddeeff) = 64
    check(flips[0][s("pt_reg")], 64, "start edge: HW(PT)")


def test_dump_roundtrip_and_tamper_detection(tmp_path):
    rng = np.random.default_rng(4)
    n, d = 6, 1
    pts = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 256, size=(n, 32), dtype=np.uint8)
    delays = rng.integers(0, 256, size=n, dtype=np.uint8)
    dr.write_inputs(tmp_path / "in.txt", KEY, pts, rnd, delays)
    check(len((tmp_path / "in.txt").read_text().splitlines()), n + 1, "input lines")

    # build the dump the GHDL bench would write, from the model
    regs, lines = dr.reset_registers(), []
    for i in range(n):
        flips, ct = dr.model_block(regs, pts[i], KEY, bytes(rnd[i]), int(delays[i]), d)
        words = [pts[i].tobytes().hex(), bytes(ct).hex()] + [str(v) for e in flips for v in e]
        lines.append(" ".join(words))
    (tmp_path / "out.txt").write_text("\n".join(lines) + "\n")
    dump = dr.read_dump(tmp_path / "out.txt", d)
    dr.verify_dump(dump, KEY, rnd, delays, d)
    check(dump.traces().shape, (n, d + 12), "trace shape")

    dump.flips[3, 5, 1] += 1                       # one wrong flip count
    with pytest.raises(AssertionError, match="ECHEC block 3, edge 5, state_reg"):
        dr.verify_dump(dump, KEY, rnd, delays, d)
    with pytest.raises(ValueError):
        dr.read_dump(tmp_path / "out.txt", d + 1)   # wrong D -> wrong word count


def test_previous_ciphertexts():
    c = np.arange(48, dtype=np.uint8).reshape(3, 16)
    p = dr.previous_ciphertexts(c)
    check(p[0].tolist(), [0] * 16, "first block after reset")
    check(p[2].tolist(), c[1].tolist(), "block 2 sees block 1")


def test_load_edge_model_signed_attack():
    # HW(x ^ k) is linear: the complement guess gives exactly -rho, so |rho|
    # cannot tell k from ~k. The signed score must.
    rng = np.random.default_rng(8)
    n = 2000
    x = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    key = np.frombuffer(KEY, dtype=np.uint8)
    leak = cpa.HW8[x ^ key[None, :]].sum(axis=1, dtype=np.int32)[:, None].astype(float)
    signed = evaluation.run_cpa_experiments(leak, x, list(KEY), 0.0, 1, [n], seed=1,
                                            hypothesis_fn=cpa.hyp_load_hw, signed=True)
    check(int(signed.max()), 0, "signed: every byte first")
    acc = cpa.CpaAccumulator(1)
    acc.update(cpa.hyp_load_hw(x, 0), leak)
    rho = acc.correlation()[:, 0]
    k0 = KEY[0]
    close(float(rho[k0 ^ 0xFF]), -float(rho[k0]), "rho(~k) = -rho(k)", 1e-9)
    assert rho[k0] > 0.2, f"ECHEC rho(k): obtenu {rho[k0]}, attendu > 0.2"
