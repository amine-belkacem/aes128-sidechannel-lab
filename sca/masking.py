"""First-order Boolean masking of AES (core V2), as a bit-exact model.

The state is split into two shares, s = s0 ^ s1. ShiftRows, MixColumns and
AddRoundKey are linear and are applied to each share on its own (the round
key is added to share 0). The S-box is the only non-linear part. It is
computed in the composite field GF((2^4)^2), where the inversion only needs
GF(2^4) multiplications, and every multiplication of two shared values is a
Trichina gate:

    c0 = (((r ^ a0*b0) ^ a0*b1) ^ a1*b0) ^ a1*b1        c1 = r

Every intermediate of that sum is masked by the fresh nibble r, so each
wire, taken alone, is independent of the secret (tests/test_masking.py
checks it). What the gate does NOT control is the order in which the
partial products arrive: if r arrives late, the output transiently shows
a*b unmasked. That is the glitch the netlist of milestone 7 is about.

Field representation
--------------------
GF(2^4) = GF(2)[y] / (y^4 + y + 1). GF(2^8) = GF(2^4)[x] / (x^2 + x + LAMBDA)
with the smallest LAMBDA that makes it irreducible. An element is a byte
hi * 16 + lo for hi * x + lo. The linear map TO_TOWER sends the AES basis
element alpha^i to BETA^i, where BETA is the smallest root of the AES
polynomial in the composite field. Inverse of a = ah x + al:

    d = LAMBDA ah^2 + ah al + al^2         (in GF(2^4))
    a^-1 = (ah d^-1) x + (ah + al) d^-1    with d^-1 = d^14 = d^6 * d^8

Masked S-box, 24 random bits = six nibbles r[0..5]:
    r0  Trichina gate ah * al
    r1  refresh of d^4 (d^2 and d^4 come from the same sharing)
    r2  Trichina gate d^2 * d^4 = d^6
    r3  Trichina gate d^6 * d^8 = d^14 = d^-1
    r4  Trichina gate ah * d^-1          (high nibble of the inverse)
    r5  Trichina gate (ah + al) * d^-1   (low nibble)
The output shares are (A M^-1 y0) ^ 0x63 and A M^-1 y1, where A is the
linear part of the AES affine map. Share 1 of the S-box output depends on
r4 and r5 only, so it is a fresh uniform mask.

Per round, 16 masked S-boxes take 16 * 24 = 384 random bits; the initial
mask is 128 bits. The key schedule is not masked (see the README).
"""

from __future__ import annotations

from typing import Dict, Sequence

import numpy as np

from sca import aes_ref

GF16_POLY = 0x13
RND_BITS_PER_SBOX = 24
RND_BYTES_PER_ROUND = 16 * RND_BITS_PER_SBOX // 8          # 48


# --------------------------------------------------------------------------
# field construction
def gf16_mul(a: int, b: int) -> int:
    r = 0
    for i in range(4):
        if (b >> i) & 1:
            r ^= a << i
    for i in (6, 5, 4):
        if (r >> i) & 1:
            r ^= GF16_POLY << (i - 4)
    return r


MUL16 = np.array([[gf16_mul(a, b) for b in range(16)] for a in range(16)], dtype=np.uint8)
SQ16 = np.array([gf16_mul(a, a) for a in range(16)], dtype=np.uint8)

LAMBDA = next(lam for lam in range(1, 16)
              if all(gf16_mul(t, t) ^ t != lam for t in range(16)))


def tower_mul(a: int, b: int) -> int:
    ah, al, bh, bl = a >> 4, a & 15, b >> 4, b & 15
    hh = gf16_mul(ah, bh)
    hi = hh ^ gf16_mul(ah, bl) ^ gf16_mul(al, bh)
    lo = gf16_mul(LAMBDA, hh) ^ gf16_mul(al, bl)
    return hi << 4 | lo


def _tower_pow(b: int, e: int) -> int:
    r = 1
    for _ in range(e):
        r = tower_mul(r, b)
    return r


BETA = next(b for b in range(2, 256)
            if _tower_pow(b, 8) ^ _tower_pow(b, 4) ^ _tower_pow(b, 3) ^ b ^ 1 == 0)


def _matrix_columns(cols: Sequence[int]) -> np.ndarray:
    """8x8 bit matrix whose column i is cols[i] (bit j of the column = row j)."""
    return np.array([[(cols[i] >> j) & 1 for i in range(8)] for j in range(8)], dtype=np.uint8)


def _apply_matrix(m: np.ndarray, v: int) -> int:
    bits = np.array([(v >> i) & 1 for i in range(8)], dtype=np.uint8)
    out = m.dot(bits) % 2
    return int(sum(int(b) << j for j, b in enumerate(out)))


def _invert_matrix(m: np.ndarray) -> np.ndarray:
    n = m.shape[0]
    a = np.concatenate([m.copy() % 2, np.eye(n, dtype=np.uint8)], axis=1)
    for c in range(n):
        p = next(r for r in range(c, n) if a[r, c])
        a[[c, p]] = a[[p, c]]
        for r in range(n):
            if r != c and a[r, c]:
                a[r] ^= a[c]
    return a[:, n:]


TO_TOWER = _matrix_columns([_tower_pow(BETA, i) for i in range(8)])
FROM_TOWER = _invert_matrix(TO_TOWER)
# linear part of the AES affine map: b ^ rotl(b,1) ^ rotl(b,2) ^ rotl(b,3) ^ rotl(b,4)
AFFINE = _matrix_columns([(1 << i) | (1 << ((i + 1) % 8)) | (1 << ((i + 2) % 8))
                          | (1 << ((i + 3) % 8)) | (1 << ((i + 4) % 8))
                          for i in range(8)])
OUT_MATRIX = AFFINE.dot(FROM_TOWER) % 2           # tower -> affine output, linear part

MAP_IN = np.array([_apply_matrix(TO_TOWER, v) for v in range(256)], dtype=np.uint8)
MAP_OUT = np.array([_apply_matrix(OUT_MATRIX, v) for v in range(256)], dtype=np.uint8)


def matrix_rows_hex(m: np.ndarray) -> list:
    """Rows of a bit matrix as bytes (bit i = column i), row 7 first, the
    order used for the VHDL constants in rtl/aes_masked_pkg.vhd."""
    return [int(sum(int(m[j, i]) << i for i in range(8))) for j in range(7, -1, -1)]


# --------------------------------------------------------------------------
# masked S-box, vectorized: every argument is an array of the same shape
def trichina(a0, a1, b0, b1, r) -> Dict[str, np.ndarray]:
    """Wires of one Trichina gate, in the order of the XOR chain."""
    p00, p01, p10, p11 = MUL16[a0, b0], MUL16[a0, b1], MUL16[a1, b0], MUL16[a1, b1]
    s1 = r ^ p00
    s2 = s1 ^ p01
    s3 = s2 ^ p10
    c0 = s3 ^ p11
    return {"p00": p00, "p01": p01, "p10": p10, "p11": p11,
            "s1": s1, "s2": s2, "s3": s3, "c0": c0, "c1": r}


def masked_sbox_wires(x0, x1, rnd) -> Dict[str, np.ndarray]:
    """All named intermediate values of the masked S-box.

    x0, x1: input shares (uint8 arrays); rnd: array of shape (..., 6) of
    nibbles r0..r5. Returns a dict wire -> array; "y0", "y1" are the
    output shares, y0 ^ y1 = SBOX[x0 ^ x1].
    """
    x0, x1 = np.asarray(x0, dtype=np.uint8), np.asarray(x1, dtype=np.uint8)
    rnd = np.asarray(rnd, dtype=np.uint8) & 15
    r = [rnd[..., i] for i in range(6)]
    w: Dict[str, np.ndarray] = {}
    t0, t1 = MAP_IN[x0], MAP_IN[x1]
    ah0, al0, ah1, al1 = t0 >> 4, t0 & 15, t1 >> 4, t1 & 15
    w.update(t0=t0, t1=t1)
    m1 = trichina(ah0, ah1, al0, al1, r[0])
    w.update({"m1_" + k: v for k, v in m1.items()})
    lam = np.uint8(LAMBDA)
    d0 = MUL16[lam, SQ16[ah0]] ^ SQ16[al0] ^ m1["c0"]
    d1 = MUL16[lam, SQ16[ah1]] ^ SQ16[al1] ^ m1["c1"]
    e2_0, e2_1 = SQ16[d0], SQ16[d1]
    e4_0, e4_1 = SQ16[e2_0] ^ r[1], SQ16[e2_1] ^ r[1]
    e8_0, e8_1 = SQ16[SQ16[e2_0]], SQ16[SQ16[e2_1]]
    w.update(d0=d0, d1=d1, e2_0=e2_0, e2_1=e2_1, e4_0=e4_0, e4_1=e4_1, e8_0=e8_0, e8_1=e8_1)
    m2 = trichina(e2_0, e2_1, e4_0, e4_1, r[2])                 # d^6
    w.update({"m2_" + k: v for k, v in m2.items()})
    m3 = trichina(m2["c0"], m2["c1"], e8_0, e8_1, r[3])         # d^14 = d^-1
    w.update({"m3_" + k: v for k, v in m3.items()})
    m4 = trichina(ah0, ah1, m3["c0"], m3["c1"], r[4])           # high nibble
    s0_, s1_ = ah0 ^ al0, ah1 ^ al1
    m5 = trichina(s0_, s1_, m3["c0"], m3["c1"], r[5])           # low nibble
    w.update({"m4_" + k: v for k, v in m4.items()})
    w.update({"m5_" + k: v for k, v in m5.items()})
    w["y0"] = MAP_OUT[(m4["c0"] << 4) | m5["c0"]] ^ np.uint8(aes_ref.AFFINE_CONSTANT)
    w["y1"] = MAP_OUT[(m4["c1"] << 4) | m5["c1"]]
    return w


def masked_sbox(x0, x1, rnd):
    w = masked_sbox_wires(x0, x1, rnd)
    return w["y0"], w["y1"]


def nibbles(rnd_bytes: np.ndarray) -> np.ndarray:
    """(..., 48) random bytes of one round -> (..., 16, 6) nibbles.

    Byte 3*j + k of the round randomness holds nibbles 2k (low) and 2k+1
    (high) of S-box j, the same packing as the rnd_round port of the core.
    """
    b = np.asarray(rnd_bytes, dtype=np.uint8).reshape(rnd_bytes.shape[:-1] + (16, 3))
    return np.stack([b[..., 0] & 15, b[..., 0] >> 4, b[..., 1] & 15, b[..., 1] >> 4,
                     b[..., 2] & 15, b[..., 2] >> 4], axis=-1)


# --------------------------------------------------------------------------
# the V2 core, vectorized over blocks
_SHIFT = np.array([0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11])


def _xtime(a):
    return ((a << 1) & 0xFF) ^ np.where(a & 0x80, 0x1B, 0).astype(np.uint8)


def _mix_columns(s: np.ndarray) -> np.ndarray:
    out = np.empty_like(s)
    for c in range(4):
        a = s[:, 4 * c:4 * c + 4]
        t = a[:, 0] ^ a[:, 1] ^ a[:, 2] ^ a[:, 3]
        for i in range(4):
            out[:, 4 * c + i] = a[:, i] ^ t ^ _xtime(a[:, i] ^ a[:, (i + 1) % 4])
    return out


def register_shares(plaintexts: np.ndarray, key: Sequence[int], mask: np.ndarray,
                    rnd_rounds: np.ndarray):
    """Values of the two share registers after each of the 11 edges.

    plaintexts, mask: (N, 16); rnd_rounds: (N, 10, 48).
    Returns s0, s1 of shape (N, 11, 16): index 0 after the load edge,
    index r after round r. s0[:, 10] ^ s1[:, 10] is the ciphertext.
    """
    pts = np.asarray(plaintexts, dtype=np.uint8)
    n = len(pts)
    rks = np.array(aes_ref.expand_key(list(key)), dtype=np.uint8)
    s0 = np.empty((n, 11, 16), dtype=np.uint8)
    s1 = np.empty((n, 11, 16), dtype=np.uint8)
    s0[:, 0] = pts ^ rks[0] ^ mask
    s1[:, 0] = mask
    for r in range(1, 11):
        y0, y1 = masked_sbox(s0[:, r - 1], s1[:, r - 1], nibbles(rnd_rounds[:, r - 1]))
        y0, y1 = y0[:, _SHIFT], y1[:, _SHIFT]
        if r < 10:
            y0, y1 = _mix_columns(y0), _mix_columns(y1)
        s0[:, r] = y0 ^ rks[r]
        s1[:, r] = y1
    return s0, s1


def hd_trace(prev: np.ndarray, curr: np.ndarray) -> np.ndarray:
    """Hamming distance per block between two (N, 16) byte arrays."""
    return np.unpackbits(prev ^ curr, axis=1).sum(axis=1).astype(np.int64)


def register_traces(plaintexts, key, mask, rnd_rounds, chained: bool = False,
                    reset_every: int = 0) -> np.ndarray:
    """Register-model traces of V2: (N, 11, 2) flips of share 0 and share 1
    at each edge, load edge first.

    chained=False: every block starts from zero registers. chained=True:
    block i starts from the final shares of block i - 1, as in the hardware
    (and from zero every reset_every blocks, if reset_every > 0).
    """
    s0, s1 = register_shares(plaintexts, key, mask, rnd_rounds)
    n = len(s0)
    out = np.empty((n, 11, 2), dtype=np.int64)
    p0 = np.zeros((n, 16), dtype=np.uint8)
    p1 = np.zeros((n, 16), dtype=np.uint8)
    if chained:
        p0[1:], p1[1:] = s0[:-1, 10], s1[:-1, 10]
        if reset_every:
            p0[::reset_every] = 0
            p1[::reset_every] = 0
    for e in range(11):
        out[:, e, 0] = hd_trace(p0, s0[:, e])
        out[:, e, 1] = hd_trace(p1, s1[:, e])
        p0, p1 = s0[:, e], s1[:, e]
    return out


# --------------------------------------------------------------------------
# exchange with tb/tb_trace_dump_v2.vhd
def write_inputs(path, key: bytes, plaintexts, masks, rnd_rounds) -> None:
    with open(path, "w", encoding="ascii") as f:
        f.write(bytes(key).hex() + "\n")
        for p, m, r in zip(plaintexts, masks, rnd_rounds):
            f.write(" ".join([bytes(p).hex(), bytes(m).hex()]
                             + [bytes(r[i]).hex() for i in range(10)]) + "\n")


def read_dump(path) -> dict:
    """Parse the dump: plaintexts, ciphertexts (N, 16) and s0, s1 (N, 11, 16)."""
    rows = []
    with open(path, encoding="ascii") as f:
        for line in f:
            fields = line.split()
            if len(fields) != 2 + 22:
                raise ValueError(f"dump line with {len(fields)} fields, expected 24")
            rows.append([list(bytes.fromhex(x)) for x in fields])
    a = np.array(rows, dtype=np.uint8)                       # (N, 24, 16)
    return {"plaintexts": a[:, 0], "ciphertexts": a[:, 1],
            "s0": a[:, 2::2], "s1": a[:, 3::2]}


def verify_dump(dump: dict, key: bytes, masks, rnd_rounds) -> None:
    """Every share register value of the hardware must match the model."""
    s0, s1 = register_shares(dump["plaintexts"], list(key), np.asarray(masks),
                             np.asarray(rnd_rounds))
    for name, got, exp in (("s0", dump["s0"], s0), ("s1", dump["s1"], s1)):
        bad = np.argwhere((got != exp).any(axis=2))
        if len(bad):
            b, e = bad[0]
            raise AssertionError(f"ECHEC {name}, block {b}, edge {e}: obtenu "
                                 f"{bytes(got[b, e]).hex()}, attendu {bytes(exp[b, e]).hex()}")
    ct = s0[:, 10] ^ s1[:, 10]
    if not np.array_equal(dump["ciphertexts"], ct):
        b = int(np.argwhere((dump["ciphertexts"] != ct).any(axis=1))[0, 0])
        raise AssertionError(f"ECHEC ciphertext, block {b}: obtenu "
                             f"{bytes(dump['ciphertexts'][b]).hex()}, attendu {bytes(ct[b]).hex()}")
