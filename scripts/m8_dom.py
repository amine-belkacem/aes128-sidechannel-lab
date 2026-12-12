"""Milestone 8: domain-oriented masking (V3), first order with glitches,
then a second-order attack.

Part 1, probes: the glitch-extended probe test of sca/dom.py, at full
size, on the DOM S-box and on three variants that each drop one design
rule (the variants must fail).

Part 2, register model (sca/dom.py, checked bit for bit against the GHDL
simulation of rtl/aes128_core_v3.vhd by scripts/run_hdl_tests.py):
  * TVLA fixed vs random plaintext, orders 1 and 2, on the 61 edges of a
    block, masks on and masks forced to zero;
  * second-order CPA on the last state edge of V2 and V3 (centered square
    of the flips of the two share registers), with Gaussian noise added,
    against a first-order CPA on the same edge with the masks off.

Part 3, glitch model: the post-fit netlist of one DOM S-box between
registers (rtl/dom_sbox_reg.vhd), simulated in Questa with the SDF
delays, on the bench of milestone 7 (same clock, same inputs, same tests):
  * every output and every output share is checked;
  * TVLA orders 1 and 2 on LUT toggles (all, settled, glitches) and on
    flip-flop toggles; CPA first and second order.

    python scripts/m8_dom.py                          # all parts (Questa: hours)
    python scripts/m8_dom.py --parts probes,register,attack   # no Questa, about 25 min
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

import gate_sim  # noqa: E402
from sca import aes_ref, cpa, dom, glitch_traces as gt, masking, metrics  # noqa: E402

SECRET_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
FIXED_PT = bytes.fromhex("00112233445566778899aabbccddeeff")
TVLA_THRESHOLD = 4.5

PROBE_SECRETS = list(range(0, 256, 16))         # 16 values of the S-box input
PROBE_RUNS = 1 << 20                            # runs per value
PROBE_SEED = 8000

N_REGISTER = 1_000_000                          # TVLA blocks (half fixed, half random)
REGISTER_SEED = 8001
N_ATTACK = 1_000_000                            # random-plaintext blocks for the CPA
ATTACK_SEED = 8002
NOISE_SIGMAS = (0.0, 8.0, 16.0)                 # in flipped bits
BATCH = 20_000

N_SBOX = 40_000
N_SBOX_OFF = 2000
SBOX_SEED = 8003
SBOX_KEY = 0x2B
FIXED_P = 0x00
GATE_PERIOD_PS = 40_000
SBOX_CYCLES = 7
SBOX_CHUNK = 1000

TEAL, VIOLET, MAGENTA, YELLOW, GREEN = "#1baf7a", "#6250d6", "#e87ba4", "#eda100", "#008300"
GREY = "#8a8986"
HW8 = np.array([bin(v).count("1") for v in range(256)], dtype=np.int64)
SBOX_TABLE = np.array([aes_ref._sbox_entry(v) for v in range(256)], dtype=np.uint8)
INV_SBOX = np.argsort(SBOX_TABLE).astype(np.uint8)
K10 = aes_ref.expand_key(list(SECRET_KEY))[10]


# --------------------------------------------------------------------------
def part_probes() -> dict:
    out = {}
    variants = {"V3 (all rules)": {},
                "without the refresh of d^4": {"refresh": False},
                "without the integration register (bank B)": {"integrate": False},
                "state in the AES basis (tower map before bank A)": {"tower_state": False}}
    for name, flags in variants.items():
        res = dom.probe_test(dom.dom_sbox_graph(**flags), PROBE_SECRETS, PROBE_RUNS, PROBE_SEED)
        worst = max(res, key=lambda d: d["z"])
        out[name] = {"probes": len(res), "max_z": worst["z"], "worst_node": worst["node"],
                     "worst_probe": worst["probe"],
                     "probes_over_6": int(sum(d["z"] > 6 for d in res)),
                     "z": {d["node"]: d["z"] for d in res}}
        print(f"  {name}: {len(res)} probes, max z {worst['z']} on {worst['node']} "
              f"{worst['probe']}", flush=True)
    out["setup"] = {"secrets": len(PROBE_SECRETS), "runs_per_secret": PROBE_RUNS,
                    "seed": PROBE_SEED, "fail_above_z": 6}
    return out


# --------------------------------------------------------------------------
def draw_v3(n: int, seed: int, fixed_vs_random: bool):
    rng = np.random.default_rng(seed)
    group = rng.integers(0, 2, n).astype(np.uint8) if fixed_vs_random else np.ones(n, np.uint8)
    pts = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    pts[group == 0] = np.frombuffer(FIXED_PT, np.uint8)
    masks = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 16, (n, 10, 16, dom.NIBBLES_PER_SBOX), dtype=np.uint8)
    return group, pts, masks, rnd


def part_register_tvla(n: int) -> dict:
    out = {}
    for name, masked in (("V3, masks on", True), ("V3, masks forced to 0", False)):
        traces, groups = [], []
        for b, start in enumerate(range(0, n, BATCH)):
            group, pts, m, r = draw_v3(min(BATCH, n - start), REGISTER_SEED + b, True)
            if not masked:
                m, r = np.zeros_like(m), np.zeros_like(r)
            traces.append(dom.register_traces(pts, SECRET_KEY, m, r, chained=True)
                          .astype(np.float32))
            groups.append(group)
        trace, group = np.concatenate(traces), np.concatenate(groups)
        res = {}
        for order in (1, 2):
            t = np.abs(metrics.tvla(trace, group, order=order))
            res[f"tvla_order{order}_abs_t_per_edge"] = [round(float(v), 2) for v in t]
            res[f"tvla_order{order}_max"] = round(float(t.max()), 2)
            res[f"tvla_order{order}_edges_over_4.5"] = int((t > TVLA_THRESHOLD).sum())
        out[name] = res
        print(f"  {name}: |t| order 1 max {res['tvla_order1_max']}, order 2 max "
              f"{res['tvla_order2_max']}", flush=True)
        del trace
    out["blocks"], out["seed"] = int(n), REGISTER_SEED
    return out


def last_edge_v2(n: int, seed: int, masked: bool):
    """Flips of both share registers of V2 at the round-10 edge, ciphertexts."""
    flips, cts = [], []
    for b, start in enumerate(range(0, n, BATCH)):
        rng = np.random.default_rng([seed, b])
        k = min(BATCH, n - start)
        pts = rng.integers(0, 256, (k, 16), dtype=np.uint8)
        m = rng.integers(0, 256, (k, 16), dtype=np.uint8)
        r = rng.integers(0, 256, (k, 10, 48), dtype=np.uint8)
        if not masked:
            m, r = np.zeros_like(m), np.zeros_like(r)
        s0, s1 = masking.register_shares(pts, SECRET_KEY, m, r)
        flips.append(HW8[s0[:, 9] ^ s0[:, 10]].sum(axis=1) + HW8[s1[:, 9] ^ s1[:, 10]].sum(axis=1))
        cts.append(s0[:, 10] ^ s1[:, 10])
    return np.concatenate(flips).astype(float), np.concatenate(cts)


def last_edge_v3(n: int, seed: int, masked: bool):
    flips, cts = [], []
    for b, start in enumerate(range(0, n, BATCH)):
        _, pts, m, r = draw_v3(min(BATCH, n - start), seed * 1000 + b, False)
        if not masked:
            m, r = np.zeros_like(m), np.zeros_like(r)
        regs = dom.core_registers(pts, SECRET_KEY, m, r)
        t0, t1 = regs["t0"], regs["t1"]
        flips.append(HW8[t0[:, 9] ^ t0[:, 10]].sum(axis=1) + HW8[t1[:, 9] ^ t1[:, 10]].sum(axis=1))
        cts.append(dom.ciphertexts(regs))
    return np.concatenate(flips).astype(float), np.concatenate(cts)


def hyp_last_round(ct: np.ndarray, j: int, tower: bool) -> np.ndarray:
    """HD of register byte p between rounds 9 and 10, 256 guesses of K10[j];
    in the tower basis for V3 (the register holds TO_TOWER of the state)."""
    c_j = ct[:, j][:, None]
    c_p = ct[:, cpa.REGISTER_BYTE_OF[j]][:, None]
    s9 = INV_SBOX[c_j ^ np.arange(256, dtype=np.uint8)[None, :]]
    if tower:
        return HW8[masking.MAP_IN[s9] ^ masking.MAP_IN[c_p]]
    return HW8[s9 ^ c_p]


ATTACK_CHECKPOINTS = [500, 1000, 2000, 5000, 10_000, 20_000, 50_000, 100_000, 150_000,
                      200_000, 300_000, 500_000, 700_000, 1_000_000]


def cpa_curve(x: np.ndarray, ct: np.ndarray, tower: bool) -> dict:
    """Ranks of the 16 bytes of K10 at each checkpoint; the traces x are
    already preprocessed (centered square for the second order)."""
    cps = [c for c in ATTACK_CHECKPOINTS if c <= len(x)]
    ranks = np.zeros((len(cps), 16), dtype=np.int64)
    for j in range(16):
        acc, done = cpa.CpaAccumulator(1), 0
        for i, stop in enumerate(cps):
            for a in range(done, stop, 100_000):
                b = min(a + 100_000, stop)
                acc.update(hyp_last_round(ct[a:b], j, tower), x[a:b, None])
            done = stop
            ranks[i, j] = cpa.key_rank(np.abs(acc.correlation()[:, 0]), K10[j])
    found = (ranks == 0).sum(axis=1)
    all_from = next((cps[i] for i in range(len(cps)) if (found[i:] == 16).all()), None)
    return {"checkpoints": cps, "bytes_found": found.tolist(), "all_16_from": all_from,
            "final_ranks": ranks[-1].tolist()}


def part_attack(n: int) -> dict:
    out = {"blocks": n, "seed": ATTACK_SEED, "noise_sigmas": list(NOISE_SIGMAS), "runs": {}}
    noise_rng = np.random.default_rng(ATTACK_SEED + 1)
    sets = {"V2, masks on": (last_edge_v2(n, ATTACK_SEED, True), False, 2),
            "V3, masks on": (last_edge_v3(n, ATTACK_SEED, True), True, 2),
            "V3, masks off": (last_edge_v3(n, ATTACK_SEED + 7, False), True, 1)}
    for name, ((flips, ct), tower, order) in sets.items():
        for sigma in NOISE_SIGMAS:
            x = flips + (noise_rng.normal(0, sigma, len(flips)) if sigma else 0)
            if order == 2:
                x = (x - x.mean()) ** 2
            res = cpa_curve(x, ct, tower)
            key = f"{name}, order {order}, sigma {sigma:g}"
            out["runs"][key] = res
            print(f"  {key}: all 16 bytes from {res['all_16_from']} traces, "
                  f"found {res['bytes_found'][-1]}/16 at {res['checkpoints'][-1]}", flush=True)
    # first-order CPA on V3 with masks on, for completeness
    flips, ct = sets["V3, masks on"][0]
    out["runs"]["V3, masks on, order 1, sigma 0"] = cpa_curve(flips, ct, True)
    print("  V3, masks on, order 1, sigma 0: bytes found "
          f"{out['runs']['V3, masks on, order 1, sigma 0']['bytes_found'][-1]}/16", flush=True)
    return out


# --------------------------------------------------------------------------
def sbox_inputs(n: int, seed: int, masked: bool):
    """Same drawing scheme as milestone 7, per chunk (seed, chunk index)."""
    parts = []
    for c in range(n // SBOX_CHUNK):
        rng = np.random.default_rng([seed, c])
        group = rng.integers(0, 2, SBOX_CHUNK).astype(np.uint8)
        p = rng.integers(0, 256, SBOX_CHUNK, dtype=np.uint8)
        m = rng.integers(0, 256, SBOX_CHUNK, dtype=np.uint8)
        r = rng.integers(0, 16, (SBOX_CHUNK, dom.NIBBLES_PER_SBOX), dtype=np.uint8)
        parts.append((group, p, m, r))
    group, p, m, r = (np.concatenate([q[i] for q in parts]) for i in range(4))
    p[group == 0] = FIXED_P
    if not masked:
        m[:], r[:] = 0, 0
    return group, p, p ^ np.uint8(SBOX_KEY), m, r


def simulate_sbox(n: int, masked: bool, workers: int):
    group, p, x, m, r = sbox_inputs(n, SBOX_SEED + (0 if masked else 1), masked)
    netlist = gate_sim.export_netlist("dom_sbox_reg")
    shares = np.stack([x ^ m, m], axis=1)
    extra = ["".join("%x" % v for v in row[::-1]) for row in r]        # nibble 8 first
    data = gate_sim.simulate(netlist, bytes(16), shares,
                             ROOT / "build" / "m8" / ("sbox_masked" if masked else "sbox_unmasked"),
                             workers=workers, bench="tb_gate_dom_sbox", extra=extra, groups={},
                             period_ps=GATE_PERIOD_PS, cycles_per_block=SBOX_CYCLES,
                             chunk=SBOX_CHUNK, timeout_s=4 * 3600)
    y = data["ciphertexts"]
    bad = int(np.sum((y[:, 0] ^ y[:, 1]) != SBOX_TABLE[x]))
    y0, y1 = dom.dom_sbox(shares[:, 0], shares[:, 1], r)
    bad_shares = int(np.sum((y[:, 0] != y0) | (y[:, 1] != y1)))
    if bad or bad_shares:
        raise AssertionError(f"ECHEC DOM S-box netlist: obtenu {bad} wrong outputs and "
                             f"{bad_shares} shares different from the model, attendu 0 et 0")
    return data, group, p


def m7_sbox_data():
    """The masked S-box of milestone 7, from its cached chunks (no Questa)."""
    import m7_masking as m7
    group, p, _, _, _ = m7.sbox_inputs(m7.N_SBOX, m7.SBOX_SEED, True)
    chunks = sorted((ROOT / "build" / "m7" / "sbox_masked" / "chunks").glob("chunk*.npz"))
    if len(chunks) * m7.SBOX_CHUNK != m7.N_SBOX:
        return None
    parts = [np.load(c) for c in chunks]
    counts = np.concatenate([q["counts"] for q in parts])
    pts = np.concatenate([q["plaintexts"] for q in parts])
    if not np.array_equal(pts[:, 1], m7.sbox_inputs(m7.N_SBOX, m7.SBOX_SEED, True)[3]):
        return None
    return {"counts": counts, "group": group, "p": p}


def unmasked_values() -> dict:
    """Each unmasked intermediate of the S-box, for every input x."""
    x = np.arange(256, dtype=np.uint8)
    v = dom.GRAPH.evaluate(dom.sbox_inputs(masking.MAP_IN[x], np.zeros(256, np.uint8),
                                           np.zeros((256, dom.NIBBLES_PER_SBOX), np.uint8)))
    return {"x (S-box input)": x,
            "d (norm)": v["d0"],
            "d^6": v["d6_0"],
            "d^-1": v["v0"],
            "inverse, high nibble": v["h00"] ^ v["h01"],
            "inverse, low nibble": v["l00"] ^ v["l01"],
            "S(x) (S-box output)": SBOX_TABLE}


def tvla_table(signals: dict, group: np.ndarray, step: int) -> tuple[dict, dict]:
    tv, curves = {}, {}
    n = len(group)
    for name, x in signals.items():
        tv[name] = {}
        for order in (1, 2):
            t = np.abs(metrics.tvla(x, group, order=order))
            curves[(name, order)] = t
            first = None
            for stop in range(step, n + 1, step):
                if np.abs(metrics.tvla(x[:stop], group[:stop], order=order)).max() > TVLA_THRESHOLD:
                    first = stop
                    break
            tv[name][f"order{order}"] = {"max_abs_t": round(float(t.max()), 2),
                                         "argmax": int(np.argmax(t)),
                                         "samples_over_4.5": int((t > TVLA_THRESHOLD).sum()),
                                         "samples": int(t.size), "first_traces_over_4.5": first}
        print(f"  TVLA {name}: {json.dumps(tv[name])}", flush=True)
    return tv, curves


def cpa_sbox(traces: np.ndarray, p: np.ndarray, order: int, models: dict) -> dict:
    """CPA on S-box traces, one model per unmasked value. Order 2: each bin
    is centered (mean over all traces) and squared, the univariate
    second-order combination that fits two shares toggling together."""
    x = traces.astype(float)
    if order == 2:
        x = (x - x.mean(axis=0)) ** 2
    guesses = np.arange(256, dtype=np.uint8)
    n = len(x)
    cps = list(range(2000, n + 1, 2000)) + ([n] if n % 2000 else [])
    att = {}
    for name, table in models.items():
        acc, done, ranks = cpa.CpaAccumulator(x.shape[1]), 0, []
        for stop in cps:
            acc.update(HW8[table[p[done:stop, None] ^ guesses[None, :]]], x[done:stop])
            done = stop
            rho = np.nan_to_num(acc.correlation())
            ranks.append(cpa.key_rank(np.abs(rho).max(axis=1), SBOX_KEY))
        found_from = next((cps[i] for i in range(len(cps)) if all(r == 0 for r in ranks[i:])),
                          None)
        att[name] = {"final_rank": ranks[-1],
                     "max_abs_rho_correct": round(float(np.abs(rho[SBOX_KEY]).max()), 4),
                     "max_abs_rho_best_wrong": round(float(np.delete(np.abs(rho), SBOX_KEY,
                                                                     axis=0).max()), 4),
                     "rank_0_from_traces": found_from}
        print(f"  CPA order {order} {name}: {json.dumps(att[name])}", flush=True)
    return att


def output_transition_model(p: np.ndarray):
    """The output register of trace i goes from S(x_{i-1}) to S(x_i): its
    flips, summed over both shares, carry HD(S(x_{i-1}), S(x_i)) at second
    order. The edge falls in the input cycle (-1) of trace i + 1."""
    prev = np.roll(p, 1)
    g = np.arange(256, dtype=np.uint8)[None, :]
    return HW8[SBOX_TABLE[prev[:, None] ^ g] ^ SBOX_TABLE[p[:, None] ^ g]]


def part_sbox(workers: int) -> tuple[dict, dict]:
    lay = gate_sim.layout(GATE_PERIOD_PS, cycles_per_block=SBOX_CYCLES)
    out = {}
    data0, group0, _ = simulate_sbox(N_SBOX_OFF, masked=False, workers=workers)
    tv0, _ = tvla_table({"LUTs, all toggles, 1 ns bins": data0["counts"][:, 0].astype(float),
                         "LUTs, settled changes, per cycle": data0["settled"][:, 0].astype(float)},
                        group0, step=100)
    out["control_masks_off"] = {"traces": N_SBOX_OFF, "tvla": tv0,
                                "simulation_seconds": round(data0["sim_seconds_total"], 1)}

    data, group, p = simulate_sbox(N_SBOX, masked=True, workers=workers)
    pc = gt.per_cycle(data["counts"], lay)
    comb, reg = pc[:, 0], pc[:, 1]
    settled = data["settled"][:, 0]
    out["verification"] = {"traces": N_SBOX, "outputs_right": N_SBOX,
                           "shares_equal_to_model": N_SBOX}
    out["activity"] = {
        "lut_toggles_per_trace_mean": round(float(comb.sum(axis=1).mean()), 1),
        "lut_settled_changes_per_trace_mean": round(float(settled.sum(axis=1).mean()), 1),
        "glitch_share": round(float(1 - settled.sum() / comb.sum()), 4),
        "flip_flop_toggles_per_trace_mean": round(float(reg.sum(axis=1).mean()), 1),
        "lut_toggles_per_cycle_mean": [round(float(v), 1) for v in comb.mean(axis=0)],
    }
    print("S-box activity: " + json.dumps(out["activity"]), flush=True)
    signals = {"LUTs, all toggles, 1 ns bins": data["counts"][:, 0].astype(float),
               "LUTs, settled changes, per cycle": settled.astype(float),
               "LUTs, glitches only, per cycle": (comb - settled).astype(float),
               "flip-flops, per cycle": reg.astype(float)}
    out["tvla"], curves = tvla_table(signals, group, step=1000)

    # CPA on the random-input traces only: with the fixed traces mixed in,
    # every guess correlates with the fixed/random difference of variance
    models = unmasked_values()
    rnd = group == 1
    traces = data["counts"][:, 0]
    out["cpa_order1"] = cpa_sbox(traces[rnd], p[rnd], 1, models)
    out["cpa_order2"] = cpa_sbox(traces[rnd], p[rnd], 2, models)
    out["cpa_traces"] = int(rnd.sum())
    # second order on the output register transition: trace i + 1 sees the
    # register go from S(x_{i-1}) to S(x_i); keep the rows where both are random
    both = np.zeros(len(p), bool)
    both[2:] = rnd[1:-1] & rnd[:-2]
    x = traces[both].astype(float)
    x = (x - x.mean(axis=0)) ** 2
    hyp = output_transition_model(np.roll(p, 1))[both]
    acc = cpa.CpaAccumulator(x.shape[1])
    acc.update(hyp, x)
    rho = np.nan_to_num(acc.correlation())
    out["cpa_order2_output_register"] = {
        "traces": int(len(x)), "rank": cpa.key_rank(np.abs(rho).max(axis=1), SBOX_KEY),
        "max_abs_rho_correct": round(float(np.abs(rho[SBOX_KEY]).max()), 4),
        "max_abs_rho_best_wrong": round(float(np.delete(np.abs(rho), SBOX_KEY, axis=0).max()), 4),
        "bin_of_max": int(np.argmax(np.abs(rho[SBOX_KEY])))}
    print("  CPA order 2, output register: " + json.dumps(out["cpa_order2_output_register"]),
          flush=True)
    out["setup"] = {
        "circuit": "dom_sbox_reg (one DOM S-box between registers), post-fit netlist, "
                   "fitter seed 1, Cyclone IV E EP4CE115F29C7",
        "timing": f"SDF slow corner 1200 mV 85 C, clock {GATE_PERIOD_PS // 1000} ns, "
                  f"{SBOX_CYCLES} cycles per trace, 1 ns bins",
        "traces": N_SBOX, "fixed_traces": int((group == 0).sum()), "seed": SBOX_SEED,
        "fixed_input": f"p = {FIXED_P:#04x}, x = p ^ k",
        "simulation_seconds_total": round(data["sim_seconds_total"] + data0["sim_seconds_total"], 1),
    }
    extra = {"curves": curves, "lay": lay, "mean_comb": data["counts"][:, 0].mean(axis=0)}
    m7 = m7_sbox_data()
    if m7 is not None:
        lay7 = gate_sim.layout(GATE_PERIOD_PS, cycles_per_block=2)
        extra["m7_curve"] = np.abs(metrics.tvla(m7["counts"][:, 0].astype(float), m7["group"], 1))
        extra["m7_lay"] = lay7
        r7 = m7["group"] == 1
        out["m7_same_tests"] = {
            "cpa_order2": cpa_sbox(m7["counts"][r7, 0], m7["p"][r7], 2,
                                   {"S(x) (S-box output)": SBOX_TABLE,
                                    "x (S-box input)": np.arange(256, dtype=np.uint8)})}
    return out, extra


# --------------------------------------------------------------------------
def cost_table() -> dict:
    """Area and speed of every core, from the synthesis CSVs (5 seeds each)."""
    rows = {"V0 (unprotected)": ("synthesis_aes128_core.csv", 11, 0),
            "V1 (dummy rounds, D = 15)": ("synthesis_aes128_core_v1_MAX_DUMMY15.csv", None, None),
            "V2 (Trichina masking)": ("synthesis_aes128_core_v2.csv", 11, 128 + 10 * 384),
            "V3 (DOM masking)": ("synthesis_aes128_core_v3.csv", dom.CYCLES_PER_BLOCK,
                                 128 + 10 * dom.RND_BITS_PER_ROUND)}
    out = {}
    for name, (fname, cycles, rnd_bits) in rows.items():
        path = ROOT / "results" / fname
        if not path.exists():
            continue
        with path.open(encoding="utf-8") as f:
            data = list(csv.DictReader(f))
        le = np.array([float(r["logic_elements"]) for r in data])
        regs = np.array([float(r["registers"]) for r in data])
        fmax = np.array([float(r["fmax_mhz"]) for r in data])
        row = {"seeds": len(data), "logic_elements": round(float(le.mean()), 1),
               "registers": round(float(regs.mean()), 1),
               "fmax_mhz_mean": round(float(fmax.mean()), 1),
               "fmax_mhz_std": round(float(fmax.std(ddof=1)), 1) if len(data) > 1 else 0.0}
        if cycles:
            row["cycles_per_block"] = cycles
            row["throughput_mbit_s"] = round(128 * float(fmax.mean()) / cycles, 1)
            row["random_bits_per_block"] = rnd_bits
        out[name] = row
    return out


# --------------------------------------------------------------------------
def plot_probes(res: dict, fig_dir: Path) -> None:
    names = [k for k in res if k != "setup"]
    fig, ax = plt.subplots(figsize=(10, 3.6))
    colors = [TEAL, MAGENTA, VIOLET, YELLOW]
    for i, (name, color) in enumerate(zip(names, colors)):
        z = np.array(sorted(res[name]["z"].values()))
        zz = np.clip(z, 0.1, None)
        ax.scatter(np.full(len(zz), i) + np.linspace(-0.3, 0.3, len(zz)), zz, s=10, color=color)
        ax.text(i, zz.max() * 2.5, f"max z = {res[name]['max_z']:,.1f}", ha="center", fontsize=8.5)
    ax.axhline(6, color=GREY, lw=1, ls="--")
    ax.text(len(names) - 0.55, 7.2, "z = 6 (fail above)", color=GREY, fontsize=8, ha="right")
    ax.set_yscale("log")
    ax.set_ylim(0.1, 1e8)
    ax.set_xticks(range(len(names)), [n.replace(" (", "\n(") for n in names], fontsize=8.5)
    ax.set_ylabel("χ² test, z (log)\nz ≤ 0.1 drawn at 0.1", fontsize=9)
    ax.set_title(f"Glitch-extended probes on the DOM S-box, {len(PROBE_SECRETS)} inputs × "
                 f"{PROBE_RUNS:,} runs: each design rule matters", fontsize=10)
    fig.tight_layout()
    fig.savefig(fig_dir / "m8_probe_test.png", dpi=150)
    plt.close(fig)


def plot_register(reg: dict, fig_dir: Path) -> None:
    fig, axes = plt.subplots(2, 1, figsize=(11, 5.4), sharex=True)
    edges = np.arange(dom.CYCLES_PER_BLOCK)
    for ax, order in zip(axes, (1, 2)):
        for name, color in (("V3, masks forced to 0", GREY), ("V3, masks on", TEAL)):
            t = np.maximum(reg[name][f"tvla_order{order}_abs_t_per_edge"], 0.05)
            ax.plot(edges, t, "o-", color=color, lw=1.2, ms=3, label=name)
        ax.axhline(TVLA_THRESHOLD, color=MAGENTA, lw=1, ls="--")
        ax.text(60.5, TVLA_THRESHOLD * 1.2, "4.5", color=MAGENTA, fontsize=8, ha="right")
        ax.set_yscale("log")
        ax.set_ylabel(f"|t|, order {order}")
    axes[1].set_xticks([0] + [6 * r for r in range(1, 11)],
                       ["load"] + [f"R{r}" for r in range(1, 11)], fontsize=8)
    axes[1].set_xlabel("clock edge (each round: banks A, B, C, D, E, then the state register)")
    axes[0].legend(frameon=False, fontsize=8.5, loc="lower right")
    fig.suptitle(f"V3 register model, {reg['blocks']:,} blocks: first order hidden, "
                 "second order still there", fontsize=10)
    fig.tight_layout()
    fig.savefig(fig_dir / "m8_tvla_register.png", dpi=150)
    plt.close(fig)


def plot_attack(att: dict, fig_dir: Path) -> None:
    sig = att["noise_sigmas"]
    fig, axes = plt.subplots(1, len(sig), figsize=(12, 3.8), sharey=True)
    styles = (("V3, masks off, order 1", GREY, "s--", "V3, masks off: CPA order 1"),
              ("V2, masks on, order 2", VIOLET, "^-", "V2, masks on: CPA order 2"),
              ("V3, masks on, order 2", TEAL, "o-", "V3, masks on: CPA order 2"))
    for ax, s in zip(axes, sig):
        for prefix, color, style, label in styles:
            r = att["runs"][f"{prefix}, sigma {s:g}"]
            ax.plot(r["checkpoints"], r["bytes_found"], style, color=color, lw=1.4, ms=4,
                    label=label)
        r = att["runs"].get(f"V3, masks on, order 1, sigma {s:g}")
        if r:
            ax.plot(r["checkpoints"], r["bytes_found"], "x:", color=MAGENTA, lw=1.2, ms=5,
                    label="V3, masks on: CPA order 1")
        ax.set_xscale("log")
        ax.set_title(f"Gaussian noise σ = {s:g} flipped bits", fontsize=9.5)
        ax.set_xlabel("traces")
        ax.set_ylim(-0.5, 16.8)
    axes[0].set_ylabel("bytes of K10 at rank 0")
    axes[0].legend(frameon=False, fontsize=8, loc="center left")
    fig.suptitle(f"Register model, last state edge, {att['blocks']:,} random blocks: "
                 "two shares stop the first order only", fontsize=10)
    fig.tight_layout()
    fig.savefig(fig_dir / "m8_second_order.png", dpi=150)
    plt.close(fig)


def plot_sbox(extra: dict, res: dict, fig_dir: Path) -> None:
    lay, curves = extra["lay"], extra["curves"]
    t_ns = (np.arange(lay.bins_per_block) - lay.bins_per_cycle) * lay.bin_ps / 1000
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(11, 6.2), sharex=True,
                                 gridspec_kw={"height_ratios": [1, 1.6]})
    a1.step(t_ns, extra["mean_comb"], where="post", color=TEAL, lw=1.1)
    a1.set_ylabel("LUT toggles\nper ns (mean)")
    period_ns = lay.period_ps / 1000
    for k, lab in enumerate(["load", "A", "B", "C", "D", "E"]):
        a1.text(k * period_ns + 1, a1.get_ylim()[1] * 0.85, lab, fontsize=8, color=GREY)
    a1.set_title(f"One DOM S-box, post-fit netlist, {res['setup']['traces']:,} traces "
                 f"(edges every {period_ns:g} ns)", fontsize=10)
    a2.step(t_ns, curves[("LUTs, all toggles, 1 ns bins", 1)], where="post", color=TEAL, lw=1.2,
            label="V3 DOM S-box, all LUT toggles, 1 ns bins")
    if "m7_curve" in extra:
        lay7 = extra["m7_lay"]
        t7 = (np.arange(lay7.bins_per_block) - lay7.bins_per_cycle) * lay7.bin_ps / 1000
        a2.step(t7, extra["m7_curve"], where="post", color=VIOLET, lw=1.2,
                label="V2 Trichina S-box (milestone 7), same bench, 40,000 traces")
    a2.axhline(TVLA_THRESHOLD, color=MAGENTA, lw=1, ls="--")
    a2.text(t_ns[-1] - 1, TVLA_THRESHOLD * 1.08, "|t| = 4.5", color=MAGENTA, fontsize=8,
            ha="right")
    a2.set_ylabel("|t|, order 1")
    a2.set_xlabel("time from the edge that loads the shares (ns)")
    a2.legend(frameon=False, fontsize=8.5, loc="upper right")
    fig.tight_layout()
    fig.savefig(fig_dir / "m8_tvla_sbox.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--parts", default="probes,register,attack,sbox",
                        help="comma-separated: probes, register, attack, sbox")
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    parts = set(args.parts.split(","))

    fig_dir, res_dir = ROOT / "figures", ROOT / "results"
    path = res_dir / "m8_dom.json"
    summary = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    if "probes" in parts:
        print("part 1: glitch-extended probes", flush=True)
        summary["probe_test"] = part_probes()
        plot_probes(summary["probe_test"], fig_dir)
    if "register" in parts:
        print("part 2a: register model, TVLA", flush=True)
        summary["register_model"] = part_register_tvla(N_REGISTER)
        plot_register(summary["register_model"], fig_dir)
    if "attack" in parts:
        print("part 2b: register model, second-order CPA", flush=True)
        summary["second_order_attack"] = part_attack(N_ATTACK)
        plot_attack(summary["second_order_attack"], fig_dir)
    if "sbox" in parts:
        print("part 3: one DOM S-box, post-fit netlist", flush=True)
        summary["gate_level_sbox"], extra = part_sbox(args.workers)
        plot_sbox(extra, summary["gate_level_sbox"], fig_dir)
    summary["cost"] = cost_table()
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"written: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
