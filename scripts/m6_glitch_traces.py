"""Milestone 6: glitch-aware traces of the V0 core, from its post-fit netlist.

1. Quartus writes the post-fit netlist of aes128_core and its slow-corner
   SDF; Questa simulates it with the delays (scripts/gate_sim.py), and every
   toggle of every LUT and flip-flop is counted per 1 ns bin.
2. The chain is checked block by block: the ciphertext must be right, and
   the flips of the 128 state and 128 key flip-flops on every edge must
   equal the register model of M2.
3. What the glitches add: toggles per cycle, total against settled (a
   glitch-free circuit would only switch the nets whose final value
   changes), when they happen inside the cycle, and how strongly each kind
   of activity correlates with the key.
4. CPA on the last round with 100 experiments, on the register toggles and
   on the LUT toggles, compared with the register model.

    python scripts/m6_glitch_traces.py               # ~3.5 h (one Questa run at a time)
    python scripts/m6_glitch_traces.py --traces 600  # quick look
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

import gate_sim  # noqa: E402
from sca import aes_ref, cpa, evaluation, glitch_traces as gt, leakage, metrics  # noqa: E402

SECRET_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
N_TRACES = 3000
TRACE_SEED = 6001
EXPERIMENT_SEED = 6002
N_EXPERIMENTS = 100
N_CHECKPOINTS = 60
BUDGET_FACTOR = 5
Z_ALPHA = 3.719
LAYOUT = gt.TraceLayout()
LAST = 11                 # index of cycle 10 (round 10) in the per-cycle arrays

TEAL, VIOLET, MAGENTA, YELLOW, GREEN = "#1baf7a", "#6250d6", "#e87ba4", "#eda100", "#008300"
GREY = "#8a8986"


def mangard(rho: float) -> float:
    return 3 + 8 * (Z_ALPHA / math.log((1 + rho) / (1 - rho))) ** 2


# --------------------------------------------------------------------------
def verify(data: dict, pts: np.ndarray) -> dict:
    """Every block: right ciphertext, and register flips = register model."""
    expected_ct = np.array([aes_ref.encrypt_block(list(p), list(SECRET_KEY)) for p in pts],
                           dtype=np.uint8)
    bad_ct = int(np.sum(~np.all(expected_ct == data["ciphertexts"], axis=1)))
    if bad_ct:
        raise AssertionError(f"ECHEC {bad_ct} gate-level ciphertexts are wrong")

    # every chunk is one Questa run that starts with a reset: the registers
    # hold 0 before the first block of each chunk
    starts = range(0, len(pts), gate_sim.CHUNK)
    model_state = np.concatenate([leakage.hamming_distance_traces(
        leakage.model_registers(pts[s:s + gate_sim.CHUNK], SECRET_KEY)) for s in starts])
    ks = aes_ref.expand_key(list(SECRET_KEY))
    hw = leakage.HW8
    key_steps = [int(hw[np.bitwise_xor(ks[e - 1], ks[e])].sum()) for e in range(1, 11)]
    first = int(hw[np.array(ks[0], dtype=np.uint8)].sum())                 # 0 -> K0 after reset
    reload = int(hw[np.bitwise_xor(ks[10], ks[0])].sum())                  # K10 -> K0
    model_key = np.tile([reload] + key_steps, (len(pts), 1))
    model_key[list(starts), 0] = first

    for name, got, exp in (("state_reg", data["state"][:, 1:], model_state),
                           ("key_reg", data["key"][:, 1:], model_key)):
        if not np.array_equal(got, exp):
            i, e = np.argwhere(got != exp)[0]
            raise AssertionError(f"ECHEC {name}, block {i}, edge {e}: obtenu {got[i, e]}, "
                                 f"attendu {exp[i, e]}")
    if data["state"][:, 0].any() or data["key"][:, 0].any():
        raise AssertionError("ECHEC registers toggled in the cycle before the load edge")
    return {"blocks": int(len(pts)), "ciphertexts_right": int(len(pts)),
            "register_flips_checked": int(model_state.size + model_key.size)}


def activity(data: dict) -> dict:
    pc = gt.per_cycle(data["counts"], LAYOUT)
    comb, reg = pc[:, 0, :], pc[:, 1, :]
    settled = data["settled"][:, 0, :]
    rounds = slice(2, 12)                                            # cycles 1..10
    glitch_share = 1 - settled[:, rounds].sum() / comb[:, rounds].sum()
    return {
        "lut_cells": 4890,
        "comb_toggles_per_round_cycle_mean": round(float(comb[:, rounds].mean()), 1),
        "comb_settled_per_round_cycle_mean": round(float(settled[:, rounds].mean()), 1),
        "glitch_share_of_comb_toggles": round(float(glitch_share), 4),
        "reg_toggles_per_round_cycle_mean": round(float(reg[:, rounds].mean()), 1),
        "comb_over_reg_toggles": round(float(comb[:, rounds].sum() / reg[:, rounds].sum()), 1),
        "comb_per_cycle_mean": [round(float(v), 1) for v in comb.mean(axis=0)],
        "settled_per_cycle_mean": [round(float(v), 1) for v in settled.mean(axis=0)],
        "reg_per_cycle_mean": [round(float(v), 1) for v in reg.mean(axis=0)],
    }


def predictions(ct: np.ndarray) -> dict:
    """Correct-key predictions of three last-round models, (N, 16) each."""
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    hd_reg = np.stack([cpa.last_round_hypotheses(ct, j)[:, k10[j]] for j in range(16)], axis=1)
    sbox_out = []
    for j in range(16):
        p = cpa.REGISTER_BYTE_OF[j]
        r9 = cpa.INV_SBOX[ct[:, j] ^ k10[j]]                      # round-9 state byte p
        sbox_out.append(leakage.HW8[cpa.SBOX[r9] ^ cpa.SBOX[ct[:, p]]])
    sbox_out = np.stack(sbox_out, axis=1)
    return {"register HD": hd_reg.astype(float),
            "S-box output HD": sbox_out.astype(float),
            "register + S-box output HD": (hd_reg + sbox_out).astype(float)}


def model_table(data: dict) -> dict:
    """Mean over 16 bytes of corr(correct prediction, activity of cycle 10)."""
    pc = gt.per_cycle(data["counts"], LAYOUT)
    sig = {"flip-flops": pc[:, 1, LAST].astype(float),
           "LUTs, all toggles": pc[:, 0, LAST].astype(float),
           "LUTs, settled only": data["settled"][:, 0, LAST].astype(float),
           "LUTs, glitches only": (pc[:, 0, LAST] - data["settled"][:, 0, LAST]).astype(float)}
    pred = predictions(data["ciphertexts"])
    out = {}
    for sname, x in sig.items():
        out[sname] = {m: round(float(np.mean([np.corrcoef(h[:, j], x)[0, 1] for j in range(16)])), 4)
                      for m, h in pred.items()}
        out[sname]["std_of_activity"] = round(float(x.std()), 1)
    return out


def rho_in_time(data: dict) -> dict:
    """corr(register-HD prediction, toggles in each 1 ns bin), mean over bytes."""
    pred = predictions(data["ciphertexts"])["register HD"]
    out = {}
    for k, name in enumerate(gt.KINDS):
        x = data["counts"][:, k, :].astype(float)
        xc = x - x.mean(axis=0)
        sx = np.sqrt((xc ** 2).sum(axis=0))
        rhos = []
        for j in range(16):
            h = pred[:, j] - pred[:, j].mean()
            with np.errstate(invalid="ignore", divide="ignore"):
                rhos.append(np.where(sx > 0, (h @ xc) / (np.sqrt((h ** 2).sum()) * sx), 0.0))
        out[name] = np.mean(rhos, axis=0)
    return out


def run_attacks(data: dict, n_exp: int) -> dict:
    pc = gt.per_cycle(data["counts"], LAYOUT)
    b0 = (LAST) * LAYOUT.bins_per_cycle
    traces = {
        "flip-flops, cycle 10": pc[:, 1, LAST:LAST + 1].astype(float),
        "LUTs, cycle 10 (sum)": pc[:, 0, LAST:LAST + 1].astype(float),
        "LUTs, 20 bins of 1 ns in cycle 10": data["counts"][:, 0, b0:b0 + LAYOUT.bins_per_cycle].astype(float),
        "all nets, cycle 10 (sum)": (pc[:, 0, LAST] + pc[:, 1, LAST])[:, None].astype(float),
    }
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    ct = data["ciphertexts"]
    pred = predictions(ct)["register HD"]
    out = {}
    for i, (name, t) in enumerate(traces.items()):
        with np.errstate(invalid="ignore", divide="ignore"):   # a bin can stay silent
            rho = float(np.mean([max(abs(np.nan_to_num(np.corrcoef(pred[:, j], t[:, s])[0, 1]))
                                     for s in range(t.shape[1])) for j in range(16)]))
        theory = mangard(rho)
        n_max = int(min(len(t), max(1000, math.ceil(BUDGET_FACTOR * theory))))
        cps = np.unique(np.geomspace(10, n_max, N_CHECKPOINTS).astype(int))
        start = time.perf_counter()
        ranks = evaluation.run_cpa_experiments(t, ct, k10, 0.0, n_exp, cps, seed=EXPERIMENT_SEED,
                                               sigma_index=i)
        full = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=False, seed=i)
        byte = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=True, seed=50 + i)
        out[name] = {
            "rho_correct_key_whole_set": round(rho, 4),
            "mangard_traces_per_byte": round(theory),
            "traces_per_experiment": n_max,
            "n90_per_byte": byte.value, "n90_per_byte_ci95": [byte.ci_low, byte.ci_high],
            "n90_full_key": full.value, "n90_full_key_ci95": [full.ci_low, full.ci_high],
            "final_success_rate_full_key": float(metrics.success_rate_full_key(ranks)[-1]),
            "seconds": round(time.perf_counter() - start, 1),
        }
        print(f"  {name}: {json.dumps(out[name])}", flush=True)
    return out


# --------------------------------------------------------------------------
def plot_activity(data: dict, act: dict, fig_dir: Path) -> None:
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(12, 4), gridspec_kw={"width_ratios": [1.6, 1]})
    t = (np.arange(LAYOUT.bins_per_block) - LAYOUT.bins_per_cycle) * LAYOUT.bin_ps / 1000
    comb = data["counts"][:, 0, :].mean(axis=0)
    reg = data["counts"][:, 1, :].mean(axis=0)
    a1.step(t, comb, where="post", color=TEAL, lw=1.3, label="LUT outputs")
    a1.set_xlabel("time from the load edge (ns), 1 ns bins, clock period 20 ns")
    a1.set_ylabel("LUT toggles per ns (mean)", color=TEAL)
    a1.tick_params(axis="y", colors=TEAL)
    a1b = a1.twinx()
    a1b.step(t, reg, where="post", color=VIOLET, lw=1.3, label="flip-flop outputs")
    a1b.set_ylabel("flip-flop toggles per ns (mean)", color=VIOLET)
    a1b.tick_params(axis="y", colors=VIOLET)
    for c in range(LAYOUT.cycles_per_block):
        a1.axvline((c - 1) * LAYOUT.period_ps / 1000, color=GREY, lw=0.4, ls=":")
    h1, l1 = a1.get_legend_handles_labels()
    h2, l2 = a1b.get_legend_handles_labels()
    a1.set_ylim(0, comb.max() * 1.3)
    a1b.set_ylim(0, reg.max() * 1.3)
    a1.legend(h1 + h2, l1 + l2, loc="upper center", ncol=2, frameon=False, fontsize=8.5)
    a1.set_title("Where the switching happens (mean over all blocks)", fontsize=10)

    cyc = np.arange(-1, LAYOUT.cycles_per_block - 1)
    w = 0.38
    a2.bar(cyc - w / 2, act["comb_per_cycle_mean"], w, color=TEAL, label="LUT toggles, total")
    a2.bar(cyc + w / 2, act["settled_per_cycle_mean"], w, color=MAGENTA,
           label="LUT toggles, settled only (no glitch)")
    a2.set_xticks(cyc, ["in", "load"] + [f"R{r}" for r in range(1, 11)], fontsize=8)
    a2.set_ylabel("toggles per clock cycle (mean)")
    a2.set_title(f"{100 * act['glitch_share_of_comb_toggles']:.0f} % of LUT toggles are glitches",
                 fontsize=10)
    a2.legend(loc="upper right", frameon=False, fontsize=8)
    a2.set_ylim(0, max(act["comb_per_cycle_mean"]) * 1.25)
    fig.tight_layout()
    fig.savefig(fig_dir / "m6_activity.png", dpi=150)
    plt.close(fig)


def plot_rho_time(rho_t: dict, fig_dir: Path) -> None:
    fig, ax = plt.subplots(figsize=(10, 3.8))
    t = (np.arange(LAYOUT.bins_per_block) - LAYOUT.bins_per_cycle) * LAYOUT.bin_ps / 1000
    ax.step(t, rho_t["comb"], where="post", color=TEAL, lw=1.4, label="LUT toggles")
    ax.step(t, rho_t["reg"], where="post", color=VIOLET, lw=1.4, label="flip-flop toggles")
    ax.axhline(0, color=GREY, lw=0.6)
    ax.set_xlabel("time from the load edge (ns), 1 ns bins")
    ax.set_ylabel("ρ, correct key (mean of 16 bytes)")
    ax.set_title("Where the round-10 register-HD prediction correlates", fontsize=10)
    ax.legend(loc="upper left", frameon=False, fontsize=8.5)
    last0 = LAYOUT.period_ps * 10 / 1000
    ax.axvspan(last0, last0 + LAYOUT.period_ps / 1000, color=YELLOW, alpha=0.15, lw=0)
    top = max(rho_t["comb"].max(), rho_t["reg"].max())
    ax.set_ylim(top=top * 1.25)
    ax.text(last0 - 1, top * 1.12, "cycle of round 10", fontsize=8, color=GREY, ha="right")
    fig.tight_layout()
    fig.savefig(fig_dir / "m6_correlation_in_time.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--traces", type=int, default=N_TRACES)
    parser.add_argument("--experiments", type=int, default=N_EXPERIMENTS)
    parser.add_argument("--workers", type=int, default=1,
                        help="parallel Questa runs; the free Starter licence allows only 1")
    args = parser.parse_args()

    fig_dir, res_dir = ROOT / "figures", ROOT / "results"
    fig_dir.mkdir(exist_ok=True)
    res_dir.mkdir(exist_ok=True)
    work = ROOT / "build" / "m6" / "v0"

    netlist = gate_sim.export_netlist("aes128_core")
    pts = np.random.default_rng(TRACE_SEED).integers(0, 256, size=(args.traces, 16), dtype=np.uint8)
    data = gate_sim.simulate(netlist, SECRET_KEY, pts, work, workers=args.workers)

    summary = {"verification": verify(data, pts)}
    print("verification: " + json.dumps(summary["verification"]), flush=True)
    summary["activity"] = activity(data)
    print("activity: " + json.dumps({k: v for k, v in summary["activity"].items()
                                     if not isinstance(v, list)}), flush=True)
    summary["models_cycle10"] = model_table(data)
    print("models: " + json.dumps(summary["models_cycle10"]), flush=True)
    rho_t = rho_in_time(data)
    summary["attacks"] = run_attacks(data, args.experiments)

    plot_activity(data, summary["activity"], fig_dir)
    plot_rho_time(rho_t, fig_dir)
    summary["setup"] = {
        "core": "aes128_core (V0), post-fit netlist, fitter seed 1, Cyclone IV E EP4CE115F29C7",
        "timing": "SDF slow corner 1200 mV 85 C, clock 20 ns, 1 ns bins",
        "simulator": "Questa Altera Starter FPGA Edition 2025.2",
        "traces": int(args.traces), "trace_seed": TRACE_SEED,
        "experiment_seed": EXPERIMENT_SEED, "experiments": args.experiments,
        "simulation_seconds_total": round(data["sim_seconds_total"], 1),
        "note": ("experiments draw from the same set of traces without replacement; when "
                 "the budget is the whole set, they differ only by the order of the traces"),
    }
    (res_dir / "m6_glitch_traces.json").write_text(json.dumps(summary, indent=2) + "\n",
                                                   encoding="utf-8")
    print(f"written: {res_dir / 'm6_glitch_traces.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
