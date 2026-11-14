"""Tests of the register-level leakage model (sca/leakage.py)."""

import numpy as np
import pytest

from sca import leakage
from sca.leakage import HW8, hamming_distance_traces

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")   # FIPS-197 appendix B key


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def test_hamming_weight_table():
    # 00 -> 0, ff -> 8, a5 = 1010 0101 -> 4, 80 -> 1
    check(int(HW8[0x00]), 0, "HW(00)")
    check(int(HW8[0xFF]), 8, "HW(ff)")
    check(int(HW8[0xA5]), 4, "HW(a5)")
    check(int(HW8[0x80]), 1, "HW(80)")


def test_hamming_distance_hand_computed():
    # Only byte 0 moves; byte 15 stays at 0x55 (no flips) to check it adds 0.
    sequence = [0x00, 0xFF, 0x0F, 0xF0, 0xAA, 0xAB, 0xAB, 0x00, 0x01, 0x03, 0x07, 0x0F]
    # by hand, HW(a ^ b) for each consecutive pair:
    #   00^ff=ff:8  ff^0f=f0:4  0f^f0=ff:8  f0^aa=5a:4  aa^ab=01:1  ab^ab=00:0
    #   ab^00=ab (1010 1011):5  00^01:1  01^03=02:1  03^07=04:1  07^0f=08:1
    expected = [8, 4, 8, 4, 1, 0, 5, 1, 1, 1, 1]
    regs = np.zeros((1, 12, 16), dtype=np.uint8)
    regs[0, :, 0] = sequence
    regs[0, :, 15] = 0x55
    check(hamming_distance_traces(regs)[0].tolist(), expected, "HD toy register")


def test_hamming_distance_rejects_bad_shape():
    with pytest.raises(ValueError):
        hamming_distance_traces(np.zeros((3, 11, 16), dtype=np.uint8))


def test_dump_roundtrip_and_model_check(tmp_path):
    rng = np.random.default_rng(1)
    pts = rng.integers(0, 256, size=(20, 16), dtype=np.uint8)
    regs = leakage.model_registers(pts, KEY)
    path = tmp_path / "dump.txt"
    with path.open("w") as f:
        for p, r in zip(pts, regs):
            f.write(" ".join([p.tobytes().hex()] + [row.tobytes().hex() for row in r]) + "\n")

    dump = leakage.read_register_dump(path)
    check(dump.plaintexts.tolist(), pts.tolist(), "plaintexts read back")
    leakage.verify_against_model(dump, KEY)          # must not raise

    dump.registers[7, 5, 3] ^= 0x01                   # corrupt one bit of r_4
    with pytest.raises(AssertionError, match="ECHEC trace 7, r_4"):
        leakage.verify_against_model(dump, KEY)


def test_model_registers_first_block():
    # FIPS-197 appendix B: after reset r_before = 0, r_0 = 193de3be..., r_10 = ciphertext
    pts = np.frombuffer(bytes.fromhex("3243f6a8885a308d313198a2e0370734"), dtype=np.uint8)[None, :]
    regs = leakage.model_registers(pts, KEY)
    check(regs[0, 0].tobytes().hex(), "00" * 16, "r_before")
    check(regs[0, 1].tobytes().hex(), "193de3bea0f4e22b9ac68d2ae9f84808", "r_0")
    check(regs[0, 11].tobytes().hex(), "3925841d02dc09fbdc118597196a0b32", "r_10")


def test_noise():
    rng = np.random.default_rng(0)
    clean = np.zeros((200_000, 1), dtype=np.int32)
    check(leakage.add_gaussian_noise(clean, 0.0, rng).tolist()[:3], [[0.0]] * 3, "sigma 0")
    noisy = leakage.add_gaussian_noise(clean, 3.0, rng)
    # std of 200 000 samples: relative error about 1/sqrt(2N) = 0.16 %, so 1 % is safe
    assert abs(noisy.std() - 3.0) < 0.03, f"ECHEC noise std: obtenu {noisy.std():.4f}, attendu 3.0"
    with pytest.raises(ValueError):
        leakage.add_gaussian_noise(clean, -1.0, rng)
