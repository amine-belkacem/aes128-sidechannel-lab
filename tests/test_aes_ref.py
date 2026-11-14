"""Tests of the Python AES-128 reference model.

Every expected value is either worked out by hand in the comment next to it
or copied from a NIST document (section given). The final test compares the
model against an independent implementation (pyca/cryptography) on random
blocks.
"""

import random

import pytest

from sca import aes_ref as aes


def check(obtained, expected, what):
    """Uniform failure message: ECHEC <what>: obtained ... expected ..."""
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


# --------------------------------------------------------------------------
# GF(2^8) and S-box
# --------------------------------------------------------------------------
def test_xtime_fips197_example():
    # FIPS-197 section 4.2.1: {57}*{02} = {ae}, *{04} = {47}, *{08} = {8e}, *{10} = {07}
    # by hand: 0x57 << 1 = 0xae (no carry); 0xae << 1 = 0x15c -> 0x15c ^ 0x11b = 0x47
    check(aes.xtime(0x57), 0xAE, "xtime(57)")
    check(aes.xtime(0xAE), 0x47, "xtime(ae)")
    check(aes.xtime(0x47), 0x8E, "xtime(47)")
    check(aes.xtime(0x8E), 0x07, "xtime(8e)")


def test_gf_mul_fips197_example():
    # FIPS-197 section 4.2: {57} * {83} = {c1}
    check(aes.gf_mul(0x57, 0x83), 0xC1, "57*83")


def test_gf_inverse_is_an_inverse():
    for a in range(1, 256):
        check(aes.gf_mul(a, aes.gf_inv(a)), 1, f"a*inv(a) for a={a:#04x}")


def test_sbox_hand_computed_entries():
    # x = 00: inv = 00, affine(00) = 0x63                                   -> 63
    # x = 01: inv = 01, b^rotl1^rotl2^rotl3^rotl4 = 01^02^04^08^10 = 1f,
    #         1f ^ 63 = 7c                                                   -> 7c
    check(aes.SBOX[0x00], 0x63, "S(00)")
    check(aes.SBOX[0x01], 0x7C, "S(01)")
    # FIPS-197 figure 7 (row 5, column 3): S(53) = ed
    check(aes.SBOX[0x53], 0xED, "S(53)")


def test_sbox_is_a_permutation():
    check(sorted(aes.SBOX), list(range(256)), "S-box bijective")
    for x in range(256):
        check(aes.INV_SBOX[aes.SBOX[x]], x, f"InvS(S({x:#04x}))")


def test_rcon():
    # successive xtime of 01: 01 02 04 08 10 20 40 80, then 80<<1 = 100 ^ 11b = 1b, 1b<<1 = 36
    check(list(aes.RCON), [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36], "Rcon")


# --------------------------------------------------------------------------
# Round transformations
# --------------------------------------------------------------------------
def test_shift_rows_on_index_pattern():
    # With state[i] = i, row r of column c holds r + 4c.
    # After ShiftRows, row r column c holds the old row r column (c + r) % 4.
    # Column 0 becomes (0, 5, 10, 15), column 1 (4, 9, 14, 3), ...
    expected = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]
    check(aes.shift_rows(list(range(16))), expected, "ShiftRows")


def test_mix_columns_known_column():
    # Classic column db 13 53 45 -> 8e 4d a1 bc. First byte by hand:
    # 02*db = xtime(db) = 1b6 ^ 11b = ad ; 03*13 = 26 ^ 13 = 35
    # ad ^ 35 ^ 53 ^ 45 = 8e
    state = [0xDB, 0x13, 0x53, 0x45] * 4
    check(aes.mix_columns(state)[:4], [0x8E, 0x4D, 0xA1, 0xBC], "MixColumns")


# --------------------------------------------------------------------------
# Key schedule
# --------------------------------------------------------------------------
def test_key_expansion_fips197_a1():
    # FIPS-197 appendix A.1, last four words w[40..43]
    round_keys = aes.expand_key(aes.from_hex("2b7e151628aed2a6abf7158809cf4f3c"))
    check(aes.to_hex(round_keys[1]), "a0fafe1788542cb123a339392a6c7605", "round key 1")
    check(aes.to_hex(round_keys[10]), "d014f9a8c9ee2589e13f0cc8b6630ca6", "round key 10")


def test_master_key_from_round_key_10_fips197_a1():
    # FIPS-197 A.1 again, read backwards: w[40..43] must lead back to the cipher key
    key = aes.master_key_from_last_round_key(aes.from_hex("d014f9a8c9ee2589e13f0cc8b6630ca6"))
    check(aes.to_hex(key), "2b7e151628aed2a6abf7158809cf4f3c", "master key")


def test_key_schedule_inversion_roundtrip():
    rng = random.Random(11)
    for _ in range(200):
        key = [rng.getrandbits(8) for _ in range(16)]
        k10 = aes.expand_key(key)[10]
        check(aes.master_key_from_last_round_key(k10), key, f"roundtrip {bytes(key).hex()}")


def test_next_round_key_rejects_bad_index():
    with pytest.raises(ValueError):
        aes.next_round_key([0] * 16, 0)
    with pytest.raises(ValueError):
        aes.next_round_key([0] * 16, 11)


# --------------------------------------------------------------------------
# Full block encryption (NIST known answers)
# --------------------------------------------------------------------------
NIST_VECTORS = [
    # (source, key, plaintext, ciphertext)
    ("FIPS-197 C.1", "000102030405060708090a0b0c0d0e0f",
     "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"),
    ("FIPS-197 B", "2b7e151628aed2a6abf7158809cf4f3c",
     "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32"),
    ("SP 800-38A F.1.1 #1", "2b7e151628aed2a6abf7158809cf4f3c",
     "6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97"),
    ("SP 800-38A F.1.1 #2", "2b7e151628aed2a6abf7158809cf4f3c",
     "ae2d8a571e03ac9c9eb76fac45af8e51", "f5d3d58503b9699de785895a96fdbaaf"),
    ("SP 800-38A F.1.1 #3", "2b7e151628aed2a6abf7158809cf4f3c",
     "30c81c46a35ce411e5fbc1191a0a52ef", "43b1cd7f598ece23881b00e3ed030688"),
    ("SP 800-38A F.1.1 #4", "2b7e151628aed2a6abf7158809cf4f3c",
     "f69f2445df4f9b17ad2b417be66c3710", "7b0c785e27e8ad3f8223207104725dd4"),
]


@pytest.mark.parametrize("source,key,pt,ct", NIST_VECTORS, ids=[v[0] for v in NIST_VECTORS])
def test_nist_known_answers(source, key, pt, ct):
    obtained = aes.to_hex(aes.encrypt_block(aes.from_hex(pt), aes.from_hex(key)))
    check(obtained, ct, source)


def test_register_states_fips197_appendix_b():
    # FIPS-197 appendix B, "start of round" column: the value the hardware
    # register holds before round r is register_states()[r - 1].
    states = aes.register_states(aes.from_hex("3243f6a8885a308d313198a2e0370734"),
                                 aes.from_hex("2b7e151628aed2a6abf7158809cf4f3c"))
    check(len(states), 11, "number of register values")
    check(aes.to_hex(states[0]), "193de3bea0f4e22b9ac68d2ae9f84808", "state after load")
    check(aes.to_hex(states[1]), "a49c7ff2689f352b6b5bea43026a5049", "state after round 1")
    # Careful: appendix B prints the state as a 4x4 matrix. Read row by row it
    # gives eb598b1b 402ea1c3 f2381342 1e84e7d2; the register is column-major,
    # so the expected word is that matrix read column by column.
    check(aes.to_hex(states[9]), "eb40f21e592e38848ba113e71bc342d2", "state after round 9")


def test_against_independent_implementation():
    """10 000 random blocks against pyca/cryptography (fixed seed)."""
    cryptography = pytest.importorskip("cryptography")  # noqa: F841
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    rng = random.Random(2026)
    for i in range(10_000):
        key = bytes(rng.getrandbits(8) for _ in range(16))
        pt = bytes(rng.getrandbits(8) for _ in range(16))
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        expected = encryptor.update(pt) + encryptor.finalize()
        obtained = bytes(aes.encrypt_block(list(pt), list(key)))
        check(obtained.hex(), expected.hex(), f"random block {i} (key {key.hex()})")


def test_bad_block_size_is_rejected():
    with pytest.raises(ValueError):
        aes.encrypt_block([0] * 15, [0] * 16)
    with pytest.raises(ValueError):
        aes.from_hex("00")
