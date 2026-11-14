"""Variant V1, random dummy rounds: schedule analysis and register model.

Two parts.

1. Where does the attacked operation land? The core runs 11 real
   operations (the load, then rounds 1..10) and D dummy rounds in D + 11
   slots. `operation_slot_distribution` gives the exact probability of each
   slot for the k-th real operation, for three placements:

     "coin"         at each slot a fair coin picks dummy or real, unless
                    one kind is used up (the cheapest hardware);
     "uniform"      every arrangement of the 11 real slots among the D + 11
                    is equally likely;
     "random_start" a delay delta, uniform in 0..D, of dummy rounds first,
                    then the 11 real operations in a row, then the rest
                    (the one implemented in rtl/aes128_core_v1.vhd).

   If the attacked operation is at slot s with probability p_s, a CPA on
   the single best slot sees a correlation p_max * rho (traces x 1/p_max^2)
   and a CPA on the sum of the slots weighted by p_s sees sqrt(sum p_s^2)
   * rho (traces x 1/sum p_s^2), if all slots have the same variance.

2. Register model of the V1 core, slot by slot, to check the GHDL dump
   (tb/tb_trace_dump_v1.vhd) flip by flip.

Slot numbering: slot 0 is the start edge, slots 1 .. D + 11 follow. With the
random start, the load is at slot delta + 1 and round r at slot delta + 1 + r.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from math import comb
from pathlib import Path

import numpy as np

from sca import aes_ref
from sca.leakage import HW8

REAL_OPERATIONS = 11                 # load + 10 rounds
REGISTERS = ("pt_reg", "state_reg", "key_reg", "dstate_reg", "dkey_reg")
PLACEMENTS = ("coin", "uniform", "random_start")


# --------------------------------------------------------------------------
# 1. Schedule analysis
# --------------------------------------------------------------------------
def operation_slot_distribution(placement: str, max_dummy: int, k: int) -> np.ndarray:
    """P(k-th real operation is at slot s), s = 0 .. D + 11 (slot 0 always 0).

    k = 1 is the load, k = 11 is round 10.
    """
    if not 1 <= k <= REAL_OPERATIONS:
        raise ValueError("k must be in 1..11")
    if max_dummy < 0:
        raise ValueError("max_dummy must be >= 0")
    d, n = max_dummy, REAL_OPERATIONS
    slots = d + n
    p = np.zeros(slots + 1)
    if placement == "random_start":
        p[k: k + d + 1] = 1.0 / (d + 1)
    elif placement == "uniform":
        for s in range(k, slots + 1):
            # k-1 real slots before s, n-k after, out of C(slots, n) arrangements
            p[s] = comb(s - 1, k - 1) * comb(slots - s, n - k) / comb(slots, n)
    elif placement == "coin":
        states = {(0, 0): 1.0}                        # (real done, dummy done) -> prob
        for s in range(1, slots + 1):
            new = defaultdict(float)
            for (r, q), prob in states.items():
                if r == n:
                    choices = (("dummy", 1.0),)
                elif q == d:
                    choices = (("real", 1.0),)
                else:
                    choices = (("real", 0.5), ("dummy", 0.5))
                for kind, w in choices:
                    if kind == "real":
                        new[(r + 1, q)] += prob * w
                        if r + 1 == k:
                            p[s] += prob * w
                    else:
                        new[(r, q + 1)] += prob * w
            states = new
    else:
        raise ValueError(f"unknown placement {placement!r}, expected one of {PLACEMENTS}")
    return p


@dataclass
class SpreadFactors:
    p_max: float          # probability of the most likely slot
    sum_p2: float         # sum of p_s^2
    single_slot: float    # traces factor of the best single-slot CPA, 1 / p_max^2
    weighted: float       # traces factor of the weighted-sum CPA, 1 / sum p_s^2


def spread_factors(p: np.ndarray) -> SpreadFactors:
    p_max = float(p.max())
    sum_p2 = float((p ** 2).sum())
    return SpreadFactors(p_max, sum_p2, 1.0 / p_max ** 2, 1.0 / sum_p2)


# --------------------------------------------------------------------------
# 2. Register model of aes128_core_v1
# --------------------------------------------------------------------------
def _round(state, round_key, final):
    s = aes_ref.shift_rows(aes_ref.sub_bytes(state))
    if not final:
        s = aes_ref.mix_columns(s)
    return aes_ref.add_round_key(s, round_key)


def _hd(a, b) -> int:
    return int(sum(HW8[x ^ y] for x, y in zip(a, b)))


def model_block(regs: dict, plaintext, key, rnd: bytes, delay_byte: int, max_dummy: int):
    """One encryption. regs: register values before the start edge (updated
    in place). Returns (flips (D + 12, 5) as a list of lists, ciphertext).

    Mirrors the VHDL process: dummy rounds use RCON(1) and a full round.
    """
    delta = delay_byte % (max_dummy + 1)
    plaintext, key = list(plaintext), list(key)
    flips = []

    def step(new: dict) -> None:
        flips.append([_hd(regs[r], new.get(r, regs[r])) for r in REGISTERS])
        regs.update(new)

    def dummy() -> dict:
        dk = aes_ref.next_round_key(regs["dkey_reg"], 1)
        return {"dstate_reg": _round(regs["dstate_reg"], dk, False), "dkey_reg": dk}

    step({"pt_reg": plaintext, "key_reg": key,
          "dstate_reg": list(rnd[:16]), "dkey_reg": list(rnd[16:32])})
    for _ in range(delta):
        step(dummy())
    step({"state_reg": aes_ref.add_round_key(regs["pt_reg"], regs["key_reg"]),
          "dkey_reg": aes_ref.next_round_key(regs["dkey_reg"], 1)})
    for r in range(1, aes_ref.NUM_ROUNDS + 1):
        k = aes_ref.next_round_key(regs["key_reg"], r)
        step({"state_reg": _round(regs["state_reg"], k, r == aes_ref.NUM_ROUNDS), "key_reg": k})
    for _ in range(max_dummy - delta):
        step(dummy())
    return flips, list(regs["state_reg"])


def reset_registers() -> dict:
    return {r: [0] * 16 for r in REGISTERS}


# --------------------------------------------------------------------------
# GHDL dump I/O
# --------------------------------------------------------------------------
@dataclass
class DumpV1:
    plaintexts: np.ndarray    # (N, 16) uint8
    ciphertexts: np.ndarray   # (N, 16) uint8
    flips: np.ndarray         # (N, D + 12, 5) uint8, registers in REGISTERS order

    def traces(self) -> np.ndarray:
        """(N, D + 12) total flips per edge: the register-level power trace."""
        return self.flips.sum(axis=2, dtype=np.int32)

    def __len__(self) -> int:
        return self.plaintexts.shape[0]


def write_inputs(path: Path, key: bytes, plaintexts: np.ndarray, rnd: np.ndarray,
                 delays: np.ndarray) -> None:
    if plaintexts.shape[1:] != (16,) or rnd.shape != (len(plaintexts), 32) \
            or delays.shape != (len(plaintexts),):
        raise ValueError("expected plaintexts (N, 16), rnd (N, 32), delays (N,)")
    with Path(path).open("w", encoding="ascii") as out:
        out.write(key.hex() + "\n")
        for p, r, d in zip(plaintexts.astype(np.uint8), rnd.astype(np.uint8),
                           delays.astype(np.uint8)):
            out.write(f"{p.tobytes().hex()} {r.tobytes().hex()} {int(d):02x}\n")


def read_dump(path: Path, max_dummy: int) -> DumpV1:
    edges = max_dummy + 12
    pts, cts, flips = [], [], []
    with Path(path).open("r", encoding="ascii") as f:
        for line_no, line in enumerate(f, start=1):
            words = line.split()
            if len(words) != 2 + 5 * edges:
                raise ValueError(f"{path}:{line_no}: expected {2 + 5 * edges} words, "
                                 f"got {len(words)}")
            pts.append(bytes.fromhex(words[0]))
            cts.append(bytes.fromhex(words[1]))
            flips.append([int(w) for w in words[2:]])
    if not pts:
        raise ValueError(f"{path} is empty")
    n = len(pts)
    return DumpV1(np.frombuffer(b"".join(pts), dtype=np.uint8).reshape(n, 16),
                  np.frombuffer(b"".join(cts), dtype=np.uint8).reshape(n, 16),
                  np.array(flips, dtype=np.uint8).reshape(n, edges, 5))


def verify_dump(dump: DumpV1, key: bytes, rnd: np.ndarray, delays: np.ndarray,
                max_dummy: int, count: int | None = None) -> None:
    """Every flip count of the first `count` blocks must match the model."""
    regs = reset_registers()
    n = len(dump) if count is None else min(count, len(dump))
    for i in range(n):
        flips, ct = model_block(regs, dump.plaintexts[i], key, bytes(rnd[i]), int(delays[i]),
                                max_dummy)
        if bytes(ct) != dump.ciphertexts[i].tobytes():
            raise AssertionError(f"ECHEC block {i}, ciphertext: obtenu "
                                 f"{dump.ciphertexts[i].tobytes().hex()}, attendu {bytes(ct).hex()}")
        expected = np.array(flips, dtype=np.uint8)
        if not np.array_equal(dump.flips[i], expected):
            e, r = np.argwhere(dump.flips[i] != expected)[0]
            raise AssertionError(f"ECHEC block {i}, edge {e}, {REGISTERS[r]}: obtenu "
                                 f"{dump.flips[i, e, r]}, attendu {expected[e, r]}")


def previous_ciphertexts(ciphertexts: np.ndarray) -> np.ndarray:
    """State register content before each load: the previous ciphertext
    (zero after reset for the first block)."""
    prev = np.zeros_like(ciphertexts)
    prev[1:] = ciphertexts[:-1]
    return prev
