"""Tests of the masked AES model (sca/masking.py) and of its VHDL constants."""

import re
from pathlib import Path

import numpy as np

from sca import aes_ref
from sca import masking as mk

ROOT = Path(__file__).resolve().parents[1]
SBOX = np.array([aes_ref._sbox_entry(v) for v in range(256)], dtype=np.uint8)


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def test_vhdl_constants_match_python():
    text = (ROOT / "rtl" / "aes_masked_pkg.vhd").read_text(encoding="ascii")

    def const(name):
        m = re.search(name + r"\s*:\s*mat8_t\s*:=\s*\(([^)]*)\)", text)
        return [int(h, 16) for h in re.findall(r'x"([0-9A-Fa-f]{2})"', m.group(1))]

    check(const("TO_TOWER"), mk.matrix_rows_hex(mk.TO_TOWER), "TO_TOWER")
    check(const("OUT_MAP"), mk.matrix_rows_hex(mk.OUT_MATRIX), "OUT_MAP")
    lam = int(re.search(r'LAMBDA\s*:\s*nibble_t\s*:=\s*x"([0-9A-Fa-f])"', text).group(1), 16)
    check(lam, mk.LAMBDA, "LAMBDA")


def test_field_parameters():
    # x^2 + x + 8 has no root in GF(16): 8 is not of the form t^2 + t
    check(mk.LAMBDA, 8, "LAMBDA (smallest irreducible choice)")
    check(sorted({mk.gf16_mul(t, t) ^ t for t in range(16)}), [0, 1, 2, 3, 4, 5, 6, 7],
          "values of t^2 + t (8 is not among them)")
    # y * y^3 = y^4 = y + 1 = 0b0011
    check(mk.gf16_mul(0b0010, 0b1000), 0b0011, "y * y^3 in GF(16)")
    # the map into the composite field must preserve products (field isomorphism)
    ok = all(mk.MAP_IN[aes_ref.gf_mul(a, b)] == mk.tower_mul(int(mk.MAP_IN[a]), int(mk.MAP_IN[b]))
             for a in range(0, 256, 3) for b in range(256))
    check(ok, True, "MAP_IN(a*b) == MAP_IN(a) * MAP_IN(b)")


def test_masked_sbox_all_inputs():
    rng = np.random.default_rng(1)
    x = np.repeat(np.arange(256, dtype=np.uint8), 64)
    x0 = rng.integers(0, 256, x.size, dtype=np.uint8)
    rnd = rng.integers(0, 16, (x.size, 6), dtype=np.uint8)
    y0, y1 = mk.masked_sbox(x0, x ^ x0, rnd)
    bad = np.flatnonzero((y0 ^ y1) != SBOX[x])
    check(len(bad), 0, "masked S-box outputs that do not recombine to SBOX[x]")
    # share 1 of the output depends on r4 and r5 only
    y1_again = mk.masked_sbox(x0 ^ 0x5A, x ^ x0 ^ 0x5A, rnd)[1]
    check(bool(np.array_equal(y1, y1_again)), True, "share 1 independent of the input shares")
    check(int(mk.masked_sbox(np.uint8(0x53), np.uint8(0), np.zeros(6, np.uint8))[0]),
          0xED, "S(0x53) = 0xED with zero masks (FIPS-197 figure 7)")


def _distributions(wire_names, n_rnd):
    """For each wire: histogram over (x0, r0 .. r_{n_rnd-1}) for every x."""
    grid = np.arange(256 * 16 ** n_rnd)
    x = np.repeat(np.arange(256, dtype=np.uint8), grid.size)
    g = np.tile(grid, 256)
    x0 = (g & 0xFF).astype(np.uint8)
    rnd = np.zeros((g.size, 6), dtype=np.uint8)
    for i in range(n_rnd):
        rnd[:, i] = (g >> (8 + 4 * i)) & 15
    w = mk.masked_sbox_wires(x0, x ^ x0, rnd)
    w["unsafe_factored"] = mk.MUL16[w["t0"] >> 4, (w["t0"] ^ w["t1"]) & 15]  # ah0 * al
    out = {}
    for name in wire_names:
        v = w[name].astype(np.int64)
        out[name] = np.bincount(x.astype(np.int64) * 256 + v, minlength=256 * 256).reshape(256, 256)
    return out


def test_every_early_wire_is_independent_of_the_secret():
    """Exact check, all 256 inputs, all values of x0, r0, r1: the histogram of
    each wire is the same whatever x. Covers the first Trichina gate, d, the
    refreshed powers of d and the partial products of the second gate."""
    names = ["t0", "t1", "d0", "d1", "e2_0", "e2_1", "e4_0", "e4_1", "e8_0", "e8_1"]
    names += [f"m1_{k}" for k in ("p00", "p01", "p10", "p11", "s1", "s2", "s3", "c0", "c1")]
    names += [f"m2_{k}" for k in ("p00", "p01", "p10", "p11")]
    dist = _distributions(names + ["unsafe_factored"], n_rnd=2)
    for name in names:
        h = dist[name]
        leaking = int(np.flatnonzero((h != h[0]).any(axis=1)).size)
        check(leaking, 0, f"inputs x whose {name} distribution differs from x = 0")
    # negative control: the factored product ah0 * (al0 ^ al1) = ah0 * al does
    # depend on x, and the same check must see it
    h = dist["unsafe_factored"]
    check(bool((h != h[0]).any()), True, "the check detects an unmasked wire")


def test_zero_randomness_gives_the_unmasked_core():
    key = aes_ref.from_hex("2b7e151628aed2a6abf7158809cf4f3c")
    rng = np.random.default_rng(3)
    pts = rng.integers(0, 256, (20, 16), dtype=np.uint8)
    s0, s1 = mk.register_shares(pts, key, np.zeros((20, 16), np.uint8),
                                np.zeros((20, 10, 48), np.uint8))
    check(int(s1.max()), 0, "share 1 with zero randomness")
    expected = np.array([aes_ref.register_states(list(p), key) for p in pts], dtype=np.uint8)
    check(s0.tolist(), expected.tolist(), "share 0 equals the V0 state register")


def test_register_flips_do_not_depend_on_the_data():
    """With fresh masks, the share-register flips of round 10 have the same
    mean for two fixed plaintexts (exact model, 20 000 blocks each)."""
    key = aes_ref.from_hex("2b7e151628aed2a6abf7158809cf4f3c")
    rng = np.random.default_rng(4)
    means = []
    for p in (bytes(16), bytes(range(16))):
        pts = np.tile(np.frombuffer(p, np.uint8), (20000, 1))
        t = mk.register_traces(pts, key, rng.integers(0, 256, (20000, 16), dtype=np.uint8),
                               rng.integers(0, 256, (20000, 10, 48), dtype=np.uint8))
        means.append(t[:, 10, 0].mean())
    # each flip count is Binomial(128, 1/2): mean 64, std 5.66; the difference
    # of two means of 20 000 has std 5.66 * sqrt(2 / 20000) = 0.057
    check(bool(abs(means[0] - 64) < 0.3 and abs(means[1] - 64) < 0.3), True,
          f"round-10 flips near 64 for both plaintexts ({means[0]:.3f}, {means[1]:.3f})")
