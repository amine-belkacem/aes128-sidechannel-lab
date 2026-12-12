"""Milestone 7: first-order masking (V2), register model against glitch model.

Part 1, register model (the model of M2-M5, from sca/masking.py, checked
bit for bit against the GHDL simulation of rtl/aes128_core_v2.vhd by
scripts/run_hdl_tests.py):
  * TVLA fixed vs random plaintext, first and second order, on the flips
    of the two share registers at each edge;
  * CPA on the last round, register-HD model;
  * the same with all random bits forced to zero (the masking switched
    off), as a control: the tests must see that one.

Part 2, glitch model: the post-fit netlist of V2 simulated in Questa with
the SDF delays (scripts/gate_sim.py, as in M6), blocks interleaved at
random between a fixed and a random plaintext, fresh masks for all:
  * every ciphertext and every share-register flip is checked;
  * TVLA on the toggles of the LUTs (all toggles, and settled changes
    only, which is what a glitch-free circuit would do) and of the
    flip-flops;
  * CPA on the random-plaintext blocks.

    python scripts/m7_masking.py                    # all parts (about 6 h from scratch)
    python scripts/m7_masking.py --parts register   # register model only, about 6 min
"""

from __future__ import annotations

import argparse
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
from sca import aes_ref, cpa, glitch_traces as gt, masking, metrics  # noqa: E402

SECRET_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
FIXED_PT = bytes.fromhex("00112233445566778899aabbccddeeff")   # FIPS-197 appendix C.1
TVLA_THRESHOLD = 4.5

N_REGISTER = 1_000_000          # register-model blocks (half fixed, half random)
REGISTER_SEED = 7001
N_GATE = 100                    # full-core gate-level blocks: 132 s of Questa each
N_SBOX = 40_000                 # single masked S-box traces: 0.15 s each
N_SBOX_OFF = 2000               # control: the same S-box with all masks at zero
SBOX_SEED = 7003
SBOX_KEY = 0x2B                 # key byte mixed into the S-box input: x = p ^ k
FIXED_P = 0x00
GATE_SEED = 7002
# Clock of the gate-level simulation: above the slow-corner critical path of
# the netlist (fitter seed 1), so every glitch is over before the next edge.
GATE_PERIOD_PS = 40_000
LAST = 11                       # index of the round-10 cycle in per-cycle arrays

TEAL, VIOLET, MAGENTA, YELLOW, GREEN = "#1baf7a", "#6250d6", "#e87ba4", "#eda100", "#008300"
GREY = "#8a8986"


def draw_inputs(n: int, seed: int):
    """Class (0 = fixed, 1 = random), plaintexts, masks and round randomness."""
    rng = np.random.default_rng(seed)
    group = rng.integers(0, 2, n).astype(np.uint8)
    pts = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    pts[group == 0] = np.frombuffer(FIXED_PT, np.uint8)
    masks = rng.integers(0, 256, (n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 256, (n, 10, 48), dtype=np.uint8)
    return group, pts, masks, rnd


def max_t(traces: np.ndarray, group: np.ndarray, order: int) -> tuple[float, int]:
    t = np.abs(metrics.tvla(traces, group, order=order))
    return round(float(t.max()), 2), int(np.argmax(t))


def cpa_ranks(traces: np.ndarray, ct: np.ndarray, model=cpa.last_round_hypotheses) -> list:
    """Rank of the correct byte of K10 for the 16 bytes, all traces at once."""
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    ranks = []
    for j in range(16):
        acc = cpa.CpaAccumulator(traces.shape[1])
        acc.update(model(ct, j), traces)
        ranks.append(cpa.key_rank(np.abs(acc.correlation()).max(axis=1), k10[j]))
    return ranks


def rank_summary(ranks: list) -> dict:
    return {"ranks": ranks, "bytes_found": int(sum(r == 0 for r in ranks)),
            "mean_rank": round(float(np.mean(ranks)), 1)}


# --------------------------------------------------------------------------
REGISTER_BATCH = 100_000       # blocks per batch (memory); each batch starts on a reset


def part_register(n: int) -> dict:
    out = {}
    for name, masked in (("V2, masks on", True), ("V2, masks forced to 0", False)):
        traces, groups, cts = [], [], []
        for b, start in enumerate(range(0, n, REGISTER_BATCH)):
            group, pts, m, r = draw_inputs(min(REGISTER_BATCH, n - start), REGISTER_SEED + b)
            if not masked:
                m, r = np.zeros_like(m), np.zeros_like(r)
            flips = masking.register_traces(pts, SECRET_KEY, m, r, chained=True)
            traces.append(flips.sum(axis=2).astype(np.float32))       # s0 + s1 flips per edge
            groups.append(group)
            s0, s1 = masking.register_shares(pts, SECRET_KEY, m, r)
            cts.append(s0[:, 10] ^ s1[:, 10])
        trace, group, ct = np.concatenate(traces), np.concatenate(groups), np.concatenate(cts)
        res = {}
        for order in (1, 2):
            t = np.abs(metrics.tvla(trace, group, order=order))
            res[f"tvla_order{order}_abs_t_per_edge"] = [round(float(v), 2) for v in t]
            res[f"tvla_order{order}_max"] = round(float(t.max()), 2)
        rnd_blocks = group == 1
        res["cpa_round10_register_hd"] = rank_summary(
            cpa_ranks(trace[rnd_blocks][:, 10:11].astype(float), ct[rnd_blocks]))
        res["cpa_traces"] = int(rnd_blocks.sum())
        out[name] = res
        print(f"  {name}: |t| order 1 max {res['tvla_order1_max']}, order 2 max "
              f"{res['tvla_order2_max']}, CPA bytes found "
              f"{res['cpa_round10_register_hd']['bytes_found']}/16", flush=True)
    out["blocks"] = int(n)
    out["fixed_blocks"] = int((group == 0).sum())
    out["seed"] = REGISTER_SEED
    return out


# --------------------------------------------------------------------------
def gate_extra(masks: np.ndarray, rnd: np.ndarray) -> list:
    return [" ".join([bytes(masks[i]).hex()] + [bytes(rnd[i, r]).hex() for r in range(10)])
            for i in range(len(masks))]


def verify_gate(data: dict, pts, masks, rnd) -> dict:
    """Right ciphertexts; share-register flips equal the register model."""
    n = len(pts)
    exp_ct = np.array([aes_ref.encrypt_block(list(p), list(SECRET_KEY)) for p in pts], np.uint8)
    bad = int(np.sum(~np.all(exp_ct == data["ciphertexts"], axis=1)))
    if bad:
        raise AssertionError(f"ECHEC {bad} gate-level ciphertexts are wrong")
    model = masking.register_traces(pts, SECRET_KEY, masks, rnd, chained=True,
                                    reset_every=gate_sim.CHUNK)       # each chunk starts on a reset
    for k, name in enumerate(("s0", "s1")):
        got = data[f"group_{name}"][:, 1:]                             # edges 0..10
        exp = model[:, :, k]
        if not np.array_equal(got, exp):
            i, e = np.argwhere(got != exp)[0]
            raise AssertionError(f"ECHEC {name}_reg flips, block {i}, edge {e}: "
                                 f"obtenu {got[i, e]}, attendu {exp[i, e]}")
    return {"blocks": n, "ciphertexts_right": n, "register_flips_checked": int(2 * model[:, :, 0].size)}


def part_gate(n: int, workers: int) -> tuple[dict, dict]:
    group, pts, masks, rnd = draw_inputs(n, GATE_SEED)
    netlist = gate_sim.export_netlist("aes128_core_v2")
    work = ROOT / "build" / "m7" / "v2"
    data = gate_sim.simulate(netlist, SECRET_KEY, pts, work, workers=workers,
                             bench="tb_gate_traces_v2", extra=gate_extra(masks, rnd),
                             groups={"s0": r"s0_reg", "s1": r"s1_reg"},
                             period_ps=GATE_PERIOD_PS)
    lay = gate_sim.layout(GATE_PERIOD_PS)
    out = {"verification": verify_gate(data, pts, masks, rnd)}
    print("verification: " + json.dumps(out["verification"]), flush=True)

    pc = gt.per_cycle(data["counts"], lay)
    comb, reg, settled = pc[:, 0], pc[:, 1], data["settled"][:, 0]
    rounds = slice(2, 12)
    out["activity"] = {
        "comb_toggles_per_round_cycle_mean": round(float(comb[:, rounds].mean()), 1),
        "comb_settled_per_round_cycle_mean": round(float(settled[:, rounds].mean()), 1),
        "glitch_share_of_comb_toggles": round(float(1 - settled[:, rounds].sum()
                                                    / comb[:, rounds].sum()), 4),
        "reg_toggles_per_round_cycle_mean": round(float(reg[:, rounds].mean()), 1),
    }
    print("activity: " + json.dumps(out["activity"]), flush=True)

    signals = {
        "LUTs, all toggles, 1 ns bins": data["counts"][:, 0].astype(float),
        # without the cycle before the load edge, where the bench changes the
        # plaintext inputs (a leak of the public plaintext, not of the key)
        "LUTs, all toggles, 1 ns bins, load and round cycles":
            data["counts"][:, 0, lay.bins_per_cycle:].astype(float),
        "LUTs, all toggles, per cycle": comb.astype(float),
        "LUTs, settled changes, per cycle": settled.astype(float),
        "LUTs, glitches only, per cycle": (comb - settled).astype(float),
        "flip-flops, per cycle": reg.astype(float),
    }
    tv = {}
    curves = {}
    for name, x in signals.items():
        tv[name] = {}
        for order in (1, 2):
            t = np.abs(metrics.tvla(x, group, order=order))
            curves[(name, order)] = t
            # first block count at which |t| > 4.5 anywhere (checked every 100 blocks)
            first = None
            for stop in range(200, n + 1, 100):
                if np.abs(metrics.tvla(x[:stop], group[:stop], order=order)).max() > TVLA_THRESHOLD:
                    first = stop
                    break
            tv[name][f"order{order}"] = {"max_abs_t": round(float(t.max()), 2),
                                         "samples_over_4.5": int((t > TVLA_THRESHOLD).sum()),
                                         "samples": int(t.size),
                                         "first_blocks_over_4.5": first}
        print(f"  TVLA {name}: {json.dumps(tv[name])}", flush=True)
    out["tvla"] = tv

    out["setup"] = {
        "core": "aes128_core_v2, post-fit netlist, fitter seed 1, Cyclone IV E EP4CE115F29C7",
        "timing": f"SDF slow corner 1200 mV 85 C, clock {GATE_PERIOD_PS // 1000} ns, 1 ns bins",
        "simulator": "Questa Altera Starter FPGA Edition 2025.2",
        "blocks": int(n), "fixed_blocks": int((group == 0).sum()), "seed": GATE_SEED,
        "simulation_seconds_total": round(data["sim_seconds_total"], 1),
    }
    return out, {"curves": curves, "lay": lay, "mean_comb": data["counts"][:, 0].mean(axis=0)}


# --------------------------------------------------------------------------
# single masked S-box (rtl/masked_sbox_reg.vhd)
SBOX_TABLE = np.array([aes_ref._sbox_entry(v) for v in range(256)], dtype=np.uint8)
HW8 = np.array([bin(v).count("1") for v in range(256)], dtype=np.int64)


def unmasked_values() -> dict:
    """For every input x, the value each Trichina gate shows when its mask
    arrives late (the gate output with r = 0), plus x and S(x)."""
    x = np.arange(256, dtype=np.uint8)
    w = masking.masked_sbox_wires(x, np.zeros(256, np.uint8), np.zeros((256, 6), np.uint8))
    return {"x (S-box input)": x,
            "ah * al (gate 1)": w["m1_c0"],
            "d (norm)": w["d0"],
            "d^6 (gate 2)": w["m2_c0"],
            "d^-1 (gate 3)": w["m3_c0"],
            "inverse, high nibble (gate 4)": w["m4_c0"],
            "inverse, low nibble (gate 5)": w["m5_c0"],
            "S(x) (S-box output)": SBOX_TABLE}


SBOX_CHUNK = 1000


def sbox_inputs(n: int, seed: int, masked: bool):
    """Drawn per chunk of SBOX_CHUNK traces (seed, chunk index), so a longer
    run keeps the chunks already simulated."""
    if n % SBOX_CHUNK:
        raise ValueError(f"the number of S-box traces must be a multiple of {SBOX_CHUNK}")
    parts = []
    for c in range(n // SBOX_CHUNK):
        rng = np.random.default_rng([seed, c])
        group = rng.integers(0, 2, SBOX_CHUNK).astype(np.uint8)
        p = rng.integers(0, 256, SBOX_CHUNK, dtype=np.uint8)
        m = rng.integers(0, 256, SBOX_CHUNK, dtype=np.uint8)
        r = rng.integers(0, 256, (SBOX_CHUNK, 3), dtype=np.uint8)
        parts.append((group, p, m, r))
    group, p, m, r = (np.concatenate([q[i] for q in parts]) for i in range(4))
    p[group == 0] = FIXED_P
    if not masked:
        m[:], r[:] = 0, 0
    x = p ^ np.uint8(SBOX_KEY)
    return group, p, x, m, r


def bench_nibbles(r: np.ndarray) -> np.ndarray:
    """rnd_in(23:0) is written as 3 hex bytes, the first one in bits 23:16,
    and masked_sbox takes r0 from rnd(3:0): byte 2 holds r0 and r1."""
    return np.stack([r[:, 2] & 15, r[:, 2] >> 4, r[:, 1] & 15, r[:, 1] >> 4,
                     r[:, 0] & 15, r[:, 0] >> 4], axis=1)


def simulate_sbox(n: int, masked: bool, workers: int) -> tuple:
    group, p, x, m, r = sbox_inputs(n, SBOX_SEED + (0 if masked else 1), masked)
    netlist = gate_sim.export_netlist("masked_sbox_reg")
    shares = np.stack([x ^ m, m], axis=1)
    data = gate_sim.simulate(netlist, bytes(16), shares,
                             ROOT / "build" / "m7" / ("sbox_masked" if masked else "sbox_unmasked"),
                             workers=workers, bench="tb_gate_sbox",
                             extra=[bytes(v).hex() for v in r], groups={},
                             period_ps=GATE_PERIOD_PS, cycles_per_block=2, chunk=SBOX_CHUNK,
                             timeout_s=3600)
    y = data["ciphertexts"]
    bad = int(np.sum((y[:, 0] ^ y[:, 1]) != SBOX_TABLE[x]))
    y0, y1 = masking.masked_sbox(shares[:, 0], shares[:, 1], bench_nibbles(r))
    bad_shares = int(np.sum((y[:, 0] != y0) | (y[:, 1] != y1)))
    if bad or bad_shares:
        raise AssertionError(f"ECHEC S-box netlist: obtenu {bad} wrong outputs and {bad_shares} "
                             f"shares different from the model, attendu 0 et 0")
    return data, group, p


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
                                         "samples_over_4.5": int((t > TVLA_THRESHOLD).sum()),
                                         "samples": int(t.size), "first_traces_over_4.5": first}
        print(f"  TVLA {name}: {json.dumps(tv[name])}", flush=True)
    return tv, curves


def part_sbox(workers: int) -> tuple[dict, dict]:
    lay = gate_sim.layout(GATE_PERIOD_PS, cycles_per_block=2)
    out = {}
    # control first: masks at zero, the same tests must see the leak at once
    data0, group0, _ = simulate_sbox(N_SBOX_OFF, masked=False, workers=workers)
    tv0, _ = tvla_table({"LUTs, all toggles, 1 ns bins": data0["counts"][:, 0].astype(float),
                         "LUTs, settled changes, per cycle": data0["settled"][:, 0].astype(float)},
                        group0, step=100)
    out["control_masks_off"] = {"traces": N_SBOX_OFF, "tvla": tv0}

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
    }
    print("S-box activity: " + json.dumps(out["activity"]), flush=True)
    signals = {"LUTs, all toggles, 1 ns bins": data["counts"][:, 0].astype(float),
               "LUTs, settled changes, per cycle": settled.astype(float),
               "LUTs, glitches only, per cycle": (comb - settled).astype(float),
               "flip-flops, per cycle": reg.astype(float)}
    out["tvla"], curves = tvla_table(signals, group, step=1000)

    # CPA on the random-input traces, one model per unmasked value
    rnd = group == 1
    traces = data["counts"][rnd, 0].astype(float)
    pr = p[rnd]
    n_rnd = int(rnd.sum())
    guesses = np.arange(256, dtype=np.uint8)
    cps = list(range(1000, n_rnd + 1, 1000)) + ([n_rnd] if n_rnd % 1000 else [])
    att = {}
    for name, table in unmasked_values().items():
        hyp = HW8[table[pr[:, None] ^ guesses[None, :]]]
        acc = cpa.CpaAccumulator(traces.shape[1])
        done, ranks = 0, []
        with np.errstate(invalid="ignore", divide="ignore"):
            for stop in cps:
                acc.update(hyp[done:stop], traces[done:stop])
                done = stop
                rho = np.nan_to_num(acc.correlation())                # (256, bins)
                ranks.append(cpa.key_rank(np.abs(rho).max(axis=1), SBOX_KEY))
        found_from = next((cps[i] for i in range(len(cps)) if all(r == 0 for r in ranks[i:])), None)
        att[name] = {"final_rank": ranks[-1],
                     "max_abs_rho_correct": round(float(np.abs(rho[SBOX_KEY]).max()), 4),
                     "max_abs_rho_best_wrong": round(float(np.delete(np.abs(rho), SBOX_KEY,
                                                                     axis=0).max()), 4),
                     "rank_0_from_traces": found_from}
        print(f"  CPA {name}: {json.dumps(att[name])}", flush=True)
    out["cpa"] = {"traces": n_rnd, "key_byte": SBOX_KEY, "models": att}
    out["setup"] = {
        "circuit": "masked_sbox_reg (one masked S-box between registers), post-fit netlist, "
                   "fitter seed 1, Cyclone IV E EP4CE115F29C7",
        "timing": f"SDF slow corner 1200 mV 85 C, clock {GATE_PERIOD_PS // 1000} ns, "
                  "2 cycles per trace, 1 ns bins",
        "traces": N_SBOX, "fixed_traces": int((group == 0).sum()), "seed": SBOX_SEED,
        "fixed_input": f"p = {FIXED_P:#04x}, x = p ^ k",
        "simulation_seconds_total": round(data["sim_seconds_total"] + data0["sim_seconds_total"], 1),
    }
    return out, {"curves": curves, "lay": lay, "mean_comb": data["counts"][:, 0].mean(axis=0)}


def plot_sbox(extra: dict, res: dict, fig_dir: Path) -> None:
    lay, curves = extra["lay"], extra["curves"]
    t_ns = (np.arange(lay.bins_per_block) - lay.bins_per_cycle) * lay.bin_ps / 1000
    fig, (a1, a2) = plt.subplots(2, 1, figsize=(10, 6), sharex=True,
                                 gridspec_kw={"height_ratios": [1, 1.6]})
    a1.step(t_ns, extra["mean_comb"], where="post", color=TEAL, lw=1.2)
    a1.set_ylabel("LUT toggles\nper ns (mean)")
    a1.set_title(f"One masked S-box, post-fit netlist, {res['setup']['traces']:,} traces",
                 fontsize=10)
    a2.step(t_ns, curves[("LUTs, all toggles, 1 ns bins", 1)], where="post", color=VIOLET,
            lw=1.3, label="all LUT toggles (glitches included), 1 ns bins")
    cyc = np.array([-lay.period_ps, 0, lay.period_ps]) / 1000
    for name, color, lab in (("LUTs, settled changes, per cycle", YELLOW,
                              "LUT settled changes only (no glitch), per cycle"),
                             ("flip-flops, per cycle", GREEN, "flip-flop toggles, per cycle")):
        v = curves[(name, 1)]
        a2.step(cyc, np.append(v, v[-1]), where="post", color=color, lw=1.8, label=lab)
    a2.axhline(TVLA_THRESHOLD, color=MAGENTA, lw=1, ls="--")
    a2.text(t_ns[0] + 0.5, TVLA_THRESHOLD * 1.08, "|t| = 4.5", color=MAGENTA, fontsize=8)
    a2.set_ylabel("|t|, order 1")
    a2.set_xlabel(f"time from the edge that loads the shares (ns), clock period "
                  f"{lay.period_ps // 1000} ns")
    top = max(float(np.max(curves[(k, 1)])) for k in ("LUTs, all toggles, 1 ns bins",
                                                      "LUTs, settled changes, per cycle",
                                                      "flip-flops, per cycle"))
    a2.set_ylim(0, max(top, TVLA_THRESHOLD) * 1.3)
    a2.legend(frameon=False, fontsize=8.5, loc="upper right")
    fig.tight_layout()
    fig.savefig(fig_dir / "m7_tvla_sbox.png", dpi=150)
    plt.close(fig)

    models = res["cpa"]["models"]
    names = list(models)
    fig, ax = plt.subplots(figsize=(10, 4))
    y = np.arange(len(names))
    corr = [models[k]["max_abs_rho_correct"] for k in names]
    wrong = [models[k]["max_abs_rho_best_wrong"] for k in names]
    ax.barh(y - 0.2, corr, height=0.38, color=TEAL, label="correct key byte")
    ax.barh(y + 0.2, wrong, height=0.38, color=GREY, label="best of the 255 wrong guesses")
    for i, k in enumerate(names):
        ax.text(max(corr[i], wrong[i]) * 1.02, i, f"rank {models[k]['final_rank']}",
                va="center", fontsize=8)
    ax.set_yticks(y, names, fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlabel(f"max |ρ| over the {lay.bins_per_block} bins, "
                  f"{res['cpa']['traces']:,} random-input traces")
    ax.set_xlim(0, max(corr + wrong) * 1.25)
    ax.legend(frameon=False, fontsize=8.5, loc="lower right")
    ax.set_title("CPA on the toggles of one masked S-box: which unmasked value leaks",
                 fontsize=10)
    fig.tight_layout()
    fig.savefig(fig_dir / "m7_cpa_sbox.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
def plot_register(reg: dict, fig_dir: Path) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.8), sharey=True)
    edges = np.arange(11)
    labels = ["load"] + [f"R{r}" for r in range(1, 11)]
    for ax, order in zip(axes, (1, 2)):
        for name, color in (("V2, masks forced to 0", GREY), ("V2, masks on", TEAL)):
            t = np.maximum(reg[name][f"tvla_order{order}_abs_t_per_edge"], 0.05)
            ax.plot(edges, t, "o-", color=color, lw=1.4, ms=4, label=name)
        ax.axhline(TVLA_THRESHOLD, color=MAGENTA, lw=1, ls="--")
        ax.text(10.4, TVLA_THRESHOLD * 1.15, "4.5", color=MAGENTA, fontsize=8, ha="right")
        ax.set_yscale("log")
        ax.set_xticks(edges, labels, fontsize=8)
        ax.set_title(f"order {order}", fontsize=10)
        ax.set_xlabel("clock edge")
    axes[0].set_ylabel("|t|, fixed vs random")
    axes[0].legend(frameon=False, fontsize=8.5, loc="lower left")
    fig.suptitle(f"Register model, {reg['blocks']:,} blocks: masking hides the first order only",
                 fontsize=10)
    fig.tight_layout()
    fig.savefig(fig_dir / "m7_tvla_register.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--parts", default="register,core,sbox",
                        help="comma-separated: register, core, sbox")
    parser.add_argument("--register-blocks", type=int, default=N_REGISTER)
    parser.add_argument("--gate-blocks", type=int, default=N_GATE)
    parser.add_argument("--workers", type=int, default=1)
    args = parser.parse_args()
    parts = set(args.parts.split(","))

    fig_dir, res_dir = ROOT / "figures", ROOT / "results"
    path = res_dir / "m7_masking.json"
    summary = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}

    if "register" in parts:
        print("part 1: register model", flush=True)
        summary["register_model"] = part_register(args.register_blocks)
        plot_register(summary["register_model"], fig_dir)
    if "core" in parts:
        print("part 2: full V2 core, post-fit netlist", flush=True)
        summary["gate_level_core"], _ = part_gate(args.gate_blocks, args.workers)
    if "sbox" in parts:
        print("part 3: one masked S-box, post-fit netlist", flush=True)
        summary["gate_level_sbox"], extra = part_sbox(args.workers)
        plot_sbox(extra, summary["gate_level_sbox"], fig_dir)
    summary.pop("gate_level", None)                      # name used by an earlier version
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"written: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
