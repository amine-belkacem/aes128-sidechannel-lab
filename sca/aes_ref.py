"""Bit-exact AES-128 reference model of the hardware core.

I wrote this model myself instead of only calling a crypto library because the
side-channel work needs the *intermediate* register values, not just the
ciphertext. Every function mirrors a block of rtl/aes_pkg.vhd, and the
hardware register sequence is exposed by `register_states()`.

Byte order: a 16-byte block is stored column-major, exactly like FIPS-197
section 3.4: byte i sits at row i % 4, column i // 4. The hex string
"00112233..." therefore maps to byte 0 = 0x00, byte 1 = 0x11, and so on.
"""

from __future__ import annotations

from typing import List, Sequence

BLOCK_BYTES = 16
NUM_ROUNDS = 10
AES_POLY = 0x11B          # x^8 + x^4 + x^3 + x + 1 (FIPS-197 section 4.2)
AFFINE_CONSTANT = 0x63    # FIPS-197 equation (5.1)


# --------------------------------------------------------------------------
# GF(2^8) arithmetic
# --------------------------------------------------------------------------
def xtime(a: int) -> int:
    """Multiply by x (i.e. {02}) in GF(2^8), FIPS-197 section 4.2.1."""
    a <<= 1
    if a & 0x100:
        a ^= AES_POLY
    return a & 0xFF


def gf_mul(a: int, b: int) -> int:
    """Shift-and-add multiplication in GF(2^8)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


def gf_inv(a: int) -> int:
    """Multiplicative inverse, with the AES convention inv(0) = 0.

    a^254 = a^-1 because the multiplicative group has order 255.
    """
    if a == 0:
        return 0
    result = 1
    power = a
    exponent = 254
    while exponent:
        if exponent & 1:
            result = gf_mul(result, power)
        power = gf_mul(power, power)
        exponent >>= 1
    return result


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _sbox_entry(x: int) -> int:
    """Inverse in GF(2^8) followed by the affine map of FIPS-197 (5.1)."""
    b = gf_inv(x)
    return b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ AFFINE_CONSTANT


# Computed, not copied: a typo in a hand-typed table is a classic silent bug.
SBOX: tuple = tuple(_sbox_entry(x) for x in range(256))
INV_SBOX: tuple = tuple(SBOX.index(y) for y in range(256))


def _make_rcon() -> tuple:
    values = [0x01]
    for _ in range(NUM_ROUNDS - 1):
        values.append(xtime(values[-1]))
    return tuple(values)


RCON: tuple = _make_rcon()   # 01 02 04 08 10 20 40 80 1b 36


# --------------------------------------------------------------------------
# Round transformations (all work on a list of 16 ints)
# --------------------------------------------------------------------------
def sub_bytes(state: Sequence[int]) -> List[int]:
    return [SBOX[b] for b in state]


def shift_rows(state: Sequence[int]) -> List[int]:
    """Row r is rotated left by r positions (FIPS-197 section 5.1.2)."""
    return [state[(r + 4 * ((c + r) % 4))] for c in range(4) for r in range(4)]


def mix_columns(state: Sequence[int]) -> List[int]:
    """Each column is multiplied by {03}x^3 + {01}x^2 + {01}x + {02}."""
    out: List[int] = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c: 4 * c + 4]
        out += [
            xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3,
            a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3,
            a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3),
            (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3),
        ]
    return out


def add_round_key(state: Sequence[int], round_key: Sequence[int]) -> List[int]:
    return [s ^ k for s, k in zip(state, round_key)]


# --------------------------------------------------------------------------
# Key schedule
# --------------------------------------------------------------------------
def next_round_key(round_key: Sequence[int], round_index: int) -> List[int]:
    """Derive round key `round_index` (1..10) from round key `round_index - 1`.

    This is the on-the-fly form used by the hardware: one 128-bit key register
    updated every clock cycle.
    """
    if not 1 <= round_index <= NUM_ROUNDS:
        raise ValueError(f"round_index must be in 1..{NUM_ROUNDS}, got {round_index}")
    w3 = round_key[12:16]
    # RotWord, SubWord, then Rcon on the first byte (FIPS-197 section 5.2)
    temp = [SBOX[w3[1]] ^ RCON[round_index - 1], SBOX[w3[2]], SBOX[w3[3]], SBOX[w3[0]]]
    out: List[int] = []
    for word in range(4):
        temp = [t ^ k for t, k in zip(temp, round_key[4 * word: 4 * word + 4])]
        out += temp
    return out


def previous_round_key(round_key: Sequence[int], round_index: int) -> List[int]:
    """Inverse of `next_round_key`: round key `round_index - 1` from round key `round_index`.

    Forward: w'0 = w0 ^ t(w3), w'1 = w1 ^ w'0, w'2 = w2 ^ w'1, w'3 = w3 ^ w'2,
    with t = SubWord(RotWord(.)) ^ Rcon. Going back, w3 = w'3 ^ w'2, w2 = w'2 ^ w'1,
    w1 = w'1 ^ w'0, and only then w0 = w'0 ^ t(w3), since t needs the old w3.
    """
    if not 1 <= round_index <= NUM_ROUNDS:
        raise ValueError(f"round_index must be in 1..{NUM_ROUNDS}, got {round_index}")
    new = [list(round_key[4 * i: 4 * i + 4]) for i in range(4)]
    old = [None, None, None, None]
    for word in (3, 2, 1):
        old[word] = [a ^ b for a, b in zip(new[word], new[word - 1])]
    w3 = old[3]
    temp = [SBOX[w3[1]] ^ RCON[round_index - 1], SBOX[w3[2]], SBOX[w3[3]], SBOX[w3[0]]]
    old[0] = [a ^ b for a, b in zip(new[0], temp)]
    return [b for word in old for b in word]


def master_key_from_last_round_key(round_key_10: Sequence[int]) -> List[int]:
    """Walk the key schedule backwards from round key 10 to the cipher key.

    This is why attacking the last round is enough: AES-128's key schedule is
    invertible, so 16 recovered bytes of round key 10 give the master key.
    """
    _check_block(round_key_10, "round key 10")
    key = list(round_key_10)
    for r in range(NUM_ROUNDS, 0, -1):
        key = previous_round_key(key, r)
    return key


def expand_key(key: Sequence[int]) -> List[List[int]]:
    """Return the 11 round keys, round key 0 being the cipher key itself."""
    _check_block(key, "key")
    round_keys = [list(key)]
    for r in range(1, NUM_ROUNDS + 1):
        round_keys.append(next_round_key(round_keys[-1], r))
    return round_keys


# --------------------------------------------------------------------------
# Block encryption
# --------------------------------------------------------------------------
def register_states(plaintext: Sequence[int], key: Sequence[int]) -> List[List[int]]:
    """Successive values of the 128-bit state register of the hardware core.

    Index 0 is the value loaded on the start cycle (plaintext XOR key),
    index r (1..10) is the value after round r. Index 10 is the ciphertext.
    The side-channel model in later milestones is built on these 11 values.
    """
    _check_block(plaintext, "plaintext")
    round_keys = expand_key(key)
    state = add_round_key(plaintext, round_keys[0])
    states = [state]
    for r in range(1, NUM_ROUNDS + 1):
        state = shift_rows(sub_bytes(state))
        if r != NUM_ROUNDS:              # the last round has no MixColumns
            state = mix_columns(state)
        state = add_round_key(state, round_keys[r])
        states.append(state)
    return states


def encrypt_block(plaintext: Sequence[int], key: Sequence[int]) -> List[int]:
    return register_states(plaintext, key)[-1]


# --------------------------------------------------------------------------
# Hex helpers (the testbench vector files use 32-digit hex words)
# --------------------------------------------------------------------------
def from_hex(text: str) -> List[int]:
    data = bytes.fromhex(text.strip())
    _check_block(data, "hex block")
    return list(data)


def to_hex(block: Sequence[int]) -> str:
    return bytes(block).hex()


def _check_block(block: Sequence[int], name: str) -> None:
    if len(block) != BLOCK_BYTES:
        raise ValueError(f"{name} must be {BLOCK_BYTES} bytes, got {len(block)}")
    if any(not 0 <= b <= 0xFF for b in block):
        raise ValueError(f"{name} contains a value outside 0..255")
