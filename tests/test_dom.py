"""Tests of the DOM model (sca/dom.py, core V3) and of its VHDL constants."""

import re
from pathlib import Path

import numpy as np
import pytest

from sca import aes_ref
from sca import dom
from sca import masking as mk

ROOT = Path(__file__).resolve().parents[1]
SBOX = np.array([aes_ref._sbox_entry(v) for v in range(256)], dtype=np.uint8)
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PROBE_SECRETS = list(range(0, 256, 32))
PROBE_RUNS = 1 << 17
Z_LIMIT = 6.0


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def test_vhdl_from_tower_constant():
    text = (ROOT / "rtl" / "aes_masked_pkg.vhd").read_text(encoding="ascii")
    m = re.search(r"FROM_TOWER\s*:\s*mat8_t\s*:=\s*\(([^)]*)\)", text)
    got = [int(h, 16) for h in re.findall(r'x"([0-9A-Fa-f]{2})"', m.group(1))]
    check(got, mk.matrix_rows_hex(mk.FROM_TOWER), "FROM_TOWER")
    check([int(dom.MAP_FROM[mk.MAP_IN[v]]) for v in range(256)], list(range(256)),
          "FROM_TOWER(TO_TOWER(v))")


def test_dom_sbox_all_inputs_any_randomness():
    rng = np.random.default_rng(80)
    x = np.repeat(np.arange(256, dtype=np.uint8), 40)
    m = rng.integers(0, 256, x.size, dtype=np.uint8)
    r = rng.integers(0, 16, (x.size, dom.NIBBLES_PER_SBOX), dtype=np.uint8)
    y0, y1 = dom.dom_sbox(x ^ m, m, r)
    check(int(np.sum((y0 ^ y1) != SBOX[x])), 0, "DOM S-box outputs different from the AES S-box")
    # all randomness at zero: share 1 stays zero and share 0 is the plain S-box
    z = np.zeros((256, dom.NIBBLES_PER_SBOX), np.uint8)
    y0, y1 = dom.dom_sbox(np.arange(256, dtype=np.uint8), np.zeros(256, np.uint8), z)
    check((y0.tolist(), int(y1.max())), (SBOX.tolist(), 0), "DOM S-box with zero randomness")


def test_core_v3_matches_aes():
    rng = np.random.default_rng(81)
    n = 300
    pts = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    masks = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 16, (n, 10, 16, dom.NIBBLES_PER_SBOX), dtype=np.uint8)
    ct = dom.ciphertexts(dom.core_registers(pts, list(KEY), masks, rnd))
    for i in range(n):
        exp = bytes(aes_ref.encrypt_block(list(pts[i]), list(KEY)))
        check(bytes(ct[i]).hex(), exp.hex(), f"V3 ciphertext of block {i}")


def test_register_traces_shape_and_flips():
    rng = np.random.default_rng(82)
    n = 2000
    pts = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    masks = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 16, (n, 10, 16, dom.NIBBLES_PER_SBOX), dtype=np.uint8)
    tr = dom.register_traces(pts, KEY, masks, rnd, chained=True)
    check(tr.shape, (n, dom.CYCLES_PER_BLOCK), "trace shape")
    # in round 5 every bank goes from one uniform value to another: half of
    # its bits flip on average (state 256 bits, layers 32/24/16/16/32 nibble bits x 16)
    base = 6 * 4
    sizes = [16 * 4 * len(dom.LAYER_SLOTS[L]) for L in dom.LAYERS] + [256]
    for k, size in enumerate(sizes):
        mean = float(tr[:, base + 1 + k].mean())
        assert abs(mean - size / 2) < 0.03 * size, \
            f"ECHEC flips at edge {base + 1 + k}: obtenu {mean:.1f}, attendu about {size / 2}"


def _worst(res):
    w = max(res, key=lambda d: d["z"])
    return w["z"], w["node"], w["probe"]


def test_probes_independent_of_the_secret():
    res = dom.probe_test(dom.GRAPH, PROBE_SECRETS, PROBE_RUNS, seed=83)
    z, node, probe = _worst(res)
    assert z < Z_LIMIT, (f"ECHEC probe on {node} (flip-flops {probe}): obtenu z = {z}, "
                         f"attendu < {Z_LIMIT}")
    check(len(res) >= 60, True, "number of distinct probes (at least 60)")


@pytest.mark.parametrize("rule,flag,node", [
    ("refresh of d^4", {"refresh": False}, "g01_d"),
    ("registered integration of d", {"integrate": False}, "g01_d"),
    ("state kept in the tower basis", {"tower_state": False}, "c0_d"),
])
def test_each_rule_is_needed(rule, flag, node):
    """Negative control: without the rule, the same test must see a leak."""
    res = dom.probe_test(dom.dom_sbox_graph(**flag), PROBE_SECRETS, PROBE_RUNS, seed=84)
    z = {d["node"]: d["z"] for d in res}.get(node)
    assert z is not None and z > 100, (f"ECHEC without the {rule}, probe {node}: "
                                       f"obtenu z = {z}, attendu > 100")


def test_dump_round_trip(tmp_path):
    """write_inputs / round_hex use the packing of rnd_round(575:0)."""
    r = np.zeros((16, dom.NIBBLES_PER_SBOX), np.uint8)
    r[0, 0] = 0x1                                   # z0 of S-box 0 = bit 540 of the port
    r[15, 8] = 0xA                                  # z5 of S-box 15 = bits 35..32
    h = dom.round_hex(r)
    check(len(h), 144, "hex digits per round")
    check((h[8], h[135]), ("1", "a"), "position of z0 of S-box 0 and z5 of S-box 15")
    v = int(h, 16)
    check((v >> 540) & 15, 1, "rnd_round(543:540)")
    check((v >> 32) & 15, 0xA, "rnd_round(35:32)")
