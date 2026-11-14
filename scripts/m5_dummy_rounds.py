"""Milestone 5: random dummy rounds (V1), what they buy and what they cost.

Part A, placement analysis (exact, no simulation). For three ways of
placing D dummy rounds among the 11 real operations, the distribution of
the slot of the load and of round 10, and the factor on the traces needed
by a single-slot CPA (1 / p_max^2) and by a CPA on the sum of the slots
(1 / sum p^2). This is what chose the "random start" of the V1 core.

Part B, attacks on GHDL traces of aes128_core_v1, for D = 0, 3, 7, 15.
One pool of traces per D (register-level model: flips of the five data
registers on every edge, checked against the Python model), no extra
noise. Three attacks, each with 100 experiments when the pool is large
enough:
    round 10, sum of the D + 1 slots where it can be      (integration)
    round 10, CPA on each of the D + 1 slots, best |rho|  (single slot)
    load edge, sum of the D + 1 slots, signed score       (integration)
plus the correlation of the correct key measured on the whole pool against
the theory, two attempts to read delta from one trace and realign (without
and with profiling), and TVLA.

    python scripts/m5_dummy_rounds.py                    # full run
    python scripts/m5_dummy_rounds.py --experiments 20   # quick look
"""

from __future__ import annotations

import argparse
import csv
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

import run_hdl_tests  # noqa: E402
from sca import aes_ref, cpa, dummy_rounds as dr, evaluation, metrics  # noqa: E402

SECRET_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
D_VALUES = (0, 3, 7, 15)
POOL = 200_000
POOL_SEED = 5001
EXPERIMENT_SEED = 5002
TVLA_SEED = 5003
ALIGN_SEED = 5004
TVLA_TRACES = 40_000
TVLA_FIXED_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
MODEL_CHECK_BLOCKS = 200
SIGNAL_VARIANCE = 2.0           # Var(HD of one byte) = Var(Binomial(8, 1/2))
Z_ALPHA = 3.719
BUDGET_FACTOR = 5
MIN_BUDGET = 1000
N_CHECKPOINTS = 60
ANALYSIS_D = (1, 3, 7, 15, 31, 63)

TEAL, VIOLET, MAGENTA, YELLOW, GREEN = "#1baf7a", "#6250d6", "#e87ba4", "#eda100", "#008300"
GREY = "#8a8986"
PLACEMENT_COLORS = {"coin": MAGENTA, "uniform": VIOLET, "random_start": TEAL}
PLACEMENT_LABELS = {"coin": "coin per slot", "uniform": "uniform interleaving",
                    "random_start": "random start (V1)"}
ATTACKS = {
    "round10_sum":    ("round 10, sum of its D+1 slots", TEAL),
    "round10_single": ("round 10, best single slot", MAGENTA),
    "load_sum":       ("load edge, sum of its D+1 slots", VIOLET),
}


def mangard(rho: float) -> float:
    return 3 + 8 * (Z_ALPHA / math.log((1 + rho) / (1 - rho))) ** 2


# --------------------------------------------------------------------------
# Part A
# --------------------------------------------------------------------------
def placement_analysis(fig_dir: Path) -> dict:
    table = {}
    for placement in dr.PLACEMENTS:
        rows = {}
        for d in ANALYSIS_D:
            f_load = dr.spread_factors(dr.operation_slot_distribution(placement, d, 1))
            f_r10 = dr.spread_factors(dr.operation_slot_distribution(placement, d, 11))
            rows[str(d)] = {
                "load": {"single_slot": round(f_load.single_slot, 2),
                         "weighted": round(f_load.weighted, 2)},
                "round10": {"single_slot": round(f_r10.single_slot, 2),
                            "weighted": round(f_r10.weighted, 2)},
                # the attacker picks the weaker end
                "min_weighted": round(min(f_load.weighted, f_r10.weighted), 2),
                "min_single_slot": round(min(f_load.single_slot, f_r10.single_slot), 2),
            }
        table[placement] = rows

    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4))
    d = 15
    for placement in dr.PLACEMENTS:
        p = dr.operation_slot_distribution(placement, d, 11)
        s = np.arange(len(p))
        a1.step(s, p, where="mid", color=PLACEMENT_COLORS[placement], lw=2,
                label=PLACEMENT_LABELS[placement])
    a1.set_xlim(9, d + 12)
    a1.set_xlabel("slot after the start edge")
    a1.set_ylabel("P(round 10 in this slot)")
    a1.set_title(f"Where round 10 lands, D = {d} dummy rounds", fontsize=10)
    a1.legend(loc="upper left", frameon=False, fontsize=8.5)

    xs = np.array(ANALYSIS_D)
    for placement in dr.PLACEMENTS:
        ys = [table[placement][str(v)]["min_weighted"] for v in ANALYSIS_D]
        a2.plot(xs, ys, color=PLACEMENT_COLORS[placement], marker="o", ms=4,
                label=PLACEMENT_LABELS[placement])
    a2.plot(xs, xs + 1, color=GREY, ls="--", lw=1, label="D + 1")
    a2.set_xscale("log", base=2)
    a2.set_yscale("log", base=2)
    a2.set_xticks(xs, [str(v) for v in xs])
    a2.set_xlabel("D, dummy rounds per block")
    a2.set_ylabel("traces factor (weaker of load / round 10)")
    a2.set_title("Integration attack: how many more traces", fontsize=10)
    a2.legend(loc="upper left", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m5_placements.png", dpi=150)
    plt.close(fig)
    return table


# --------------------------------------------------------------------------
# Trace generation
# --------------------------------------------------------------------------
def pool_inputs(n: int, seed: int):
    rng = np.random.default_rng(seed)
    return (rng.integers(0, 256, size=(n, 16), dtype=np.uint8),
            rng.integers(0, 256, size=(n, 32), dtype=np.uint8),
            rng.integers(0, 256, size=n, dtype=np.uint8))


def load_or_simulate(name: str, d: int, pts, rnd, delays, work: Path) -> dict:
    cache = work / f"{name}_D{d}.npz"
    if cache.exists():
        data = np.load(cache)
        if (np.array_equal(data["plaintexts"], pts) and np.array_equal(data["rnd"], rnd)
                and np.array_equal(data["delays"], delays)):
            print(f"using cached {cache.relative_to(ROOT)}", flush=True)
            return {k: data[k] for k in data.files}
    ghdl = run_hdl_tests.find_ghdl()
    run_hdl_tests.analyze(ghdl)
    start = time.perf_counter()
    path = run_hdl_tests.record_dump_v1(ghdl, SECRET_KEY, pts, rnd, delays, d,
                                        work / f"{name}_D{d}")
    seconds = time.perf_counter() - start
    dump = dr.read_dump(path, d)
    if not np.array_equal(dump.plaintexts, pts):
        raise RuntimeError("the dump does not follow the input plaintexts")
    # the traces are only trusted if the hardware matches the model
    dr.verify_dump(dump, SECRET_KEY, rnd, delays, d, count=MODEL_CHECK_BLOCKS)
    print(f"  model check: first {MODEL_CHECK_BLOCKS} blocks match, flip by flip", flush=True)
    path.unlink()                                   # the text dump is large; the npz keeps it all
    out = {"plaintexts": pts, "rnd": rnd, "delays": delays, "ciphertexts": dump.ciphertexts,
           "flips": dump.flips, "sim_seconds": seconds}
    np.savez_compressed(cache, **out)
    return out


# --------------------------------------------------------------------------
# Part B
# --------------------------------------------------------------------------
def correct_rho(trace: np.ndarray, inputs: np.ndarray, key_bytes, hyp_fn) -> float:
    """Mean over the 16 bytes of corr(prediction of the correct key, trace)."""
    rhos = []
    for j in range(16):
        h = hyp_fn(inputs, j)[:, key_bytes[j]].astype(np.float64)
        rhos.append(np.corrcoef(h, trace)[0, 1])
    return float(np.mean(rhos))


def attack_setup(data: dict, d: int) -> dict:
    traces = data["flips"].sum(axis=2, dtype=np.int32).astype(np.float64)
    win10 = list(range(11, d + 12))       # round 10 at slot delta + 11
    winload = list(range(1, d + 2))       # load at slot delta + 1
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    x_load = dr.previous_ciphertexts(data["ciphertexts"]) ^ data["plaintexts"]
    return {
        "round10_sum": dict(clean=traces[:, win10].sum(axis=1, keepdims=True),
                            inputs=data["ciphertexts"], key=k10,
                            hyp=cpa.last_round_hypotheses, signed=False),
        "round10_single": dict(clean=traces[:, win10], inputs=data["ciphertexts"], key=k10,
                               hyp=cpa.last_round_hypotheses, signed=False),
        "load_sum": dict(clean=traces[:, winload].sum(axis=1, keepdims=True),
                         inputs=x_load, key=list(SECRET_KEY), hyp=cpa.hyp_load_hw,
                         signed=True),
        "_traces": traces, "_win10": win10, "_winload": winload,
    }


def rho_theory(setup: dict, name: str, d: int) -> float:
    """Signal covariance Var(h) = 2 diluted by p = 1/(D+1) per slot; the
    variance of the attacked sample is measured on the pool (no key needed)."""
    clean = setup[name]["clean"]
    if name == "round10_single":
        var = float(np.mean(clean.var(axis=0)))
        return SIGNAL_VARIANCE / (d + 1) / math.sqrt(SIGNAL_VARIANCE * var)
    return SIGNAL_VARIANCE / math.sqrt(SIGNAL_VARIANCE * float(clean.var()))


def rho_measured(setup: dict, name: str) -> float:
    s = setup[name]
    if name == "round10_single":
        return float(np.mean([correct_rho(s["clean"][:, i], s["inputs"], s["key"], s["hyp"])
                              for i in range(s["clean"].shape[1])]))
    return correct_rho(s["clean"][:, 0], s["inputs"], s["key"], s["hyp"])


def run_attack(setup: dict, name: str, d: int, n_exp: int, attack_index: int) -> dict:
    s = setup[name]
    rho_t = rho_theory(setup, name, d)
    theory = mangard(rho_t)
    out = {"rho_theory": round(rho_t, 4), "rho_measured_whole_pool": round(rho_measured(setup, name), 4),
           "mangard_traces_per_byte": round(theory)}
    n_max = max(MIN_BUDGET, math.ceil(BUDGET_FACTOR * theory))
    if n_max > s["clean"].shape[0]:
        out["experiments"] = None
        out["note"] = f"budget {n_max} > pool {s['clean'].shape[0]}: theory only"
        print(f"  D={d} {name}: {json.dumps(out)}", flush=True)
        return out
    cps = np.unique(np.geomspace(10, n_max, N_CHECKPOINTS).astype(int))
    start = time.perf_counter()
    ranks = evaluation.run_cpa_experiments(s["clean"], s["inputs"], s["key"], 0.0, n_exp, cps,
                                           seed=EXPERIMENT_SEED, sigma_index=100 * attack_index + d,
                                           hypothesis_fn=s["hyp"], signed=s["signed"])
    full = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=False, seed=d)
    byte = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=True, seed=100 + d)
    out.update({
        "experiments": n_exp, "traces_per_experiment": int(n_max),
        "n90_full_key": full.value, "n90_full_key_ci95": [full.ci_low, full.ci_high],
        "n90_per_byte": byte.value, "n90_per_byte_ci95": [byte.ci_low, byte.ci_high],
        "ratio_n90_byte_over_mangard": None if byte.value is None else round(byte.value / theory, 2),
        "final_success_rate_full_key": float(metrics.success_rate_full_key(ranks)[-1]),
        "seconds": round(time.perf_counter() - start, 1),
    })
    print(f"  D={d} {name}: {json.dumps(out)}", flush=True)
    return out


def alignment(data: dict, setup: dict, d: int, n_exp: int) -> dict:
    """Can delta be read from ONE trace, to put round 10 back in place?

    Why it might: with a fixed key the round keys are fixed, so a real round
    flips the state (random, variance 32) plus a constant number of key
    bits, while a dummy round flips two random registers (variance 64).
    Ten consecutive low-variance slots mark the real computation.

    unprofiled: no labels; pick the delta whose 10 round slots are closest
                to the global mean (smallest sum of squared deviations).
    profiled:   worst case, an identical device with the same key and known
                delta: Gaussian template per slot and per delta built on
                one half of the pool, maximum likelihood on the other half.
    """
    traces = setup["_traces"]
    delta = data["delays"].astype(int) % (d + 1)
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    rows = np.arange(len(traces))

    dev = (traces - traces[:, 1:].mean()) ** 2
    guess_u = np.stack([dev[:, v + 2: v + 12].sum(axis=1) for v in range(d + 1)], axis=1).argmin(axis=1)
    rho_u = correct_rho(traces[rows, guess_u + 11], data["ciphertexts"], k10,
                        cpa.last_round_hypotheses)

    rng = np.random.default_rng(ALIGN_SEED)
    order = rng.permutation(len(traces))
    train, test = order[: len(order) // 2], order[len(order) // 2:]
    mu = np.stack([traces[train][delta[train] == v].mean(axis=0) for v in range(d + 1)])
    var = np.stack([traces[train][delta[train] == v].var(axis=0) for v in range(d + 1)])
    ll = np.zeros((len(test), d + 1))
    for v in range(d + 1):                       # one delta at a time keeps the memory small
        ll[:, v] = -0.5 * (((traces[test] - mu[v]) ** 2) / var[v] + np.log(var[v])).sum(axis=1)
    guess_p = ll.argmax(axis=1)
    realigned = traces[test, guess_p + 11][:, None]
    rho_p = correct_rho(realigned[:, 0], data["ciphertexts"][test], k10, cpa.last_round_hypotheses)

    out = {"chance": round(1 / (d + 1), 4),
           "unprofiled": {"accuracy": round(float(np.mean(guess_u == delta)), 4),
                          "rho_after_realignment": round(rho_u, 4)},
           "profiled": {"accuracy": round(float(np.mean(guess_p == delta[test])), 4),
                        "rho_after_realignment": round(rho_p, 4),
                        "test_traces": int(len(test))}}
    # the realigned attack, measured like the others (on the test half only)
    theory = mangard(rho_p)
    n_max = max(MIN_BUDGET, math.ceil(BUDGET_FACTOR * theory))
    if n_max <= len(test):
        cps = np.unique(np.geomspace(10, n_max, N_CHECKPOINTS).astype(int))
        ranks = evaluation.run_cpa_experiments(realigned, data["ciphertexts"][test], k10, 0.0,
                                               n_exp, cps, seed=EXPERIMENT_SEED,
                                               sigma_index=900 + d)
        full = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=False, seed=900 + d)
        byte = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=True, seed=950 + d)
        out["profiled"].update({"mangard_traces_per_byte": round(theory),
                                "n90_per_byte": byte.value,
                                "n90_per_byte_ci95": [byte.ci_low, byte.ci_high],
                                "n90_full_key": full.value,
                                "n90_full_key_ci95": [full.ci_low, full.ci_high]})
    return out


def tvla(d: int, work: Path) -> dict:
    rng = np.random.default_rng(TVLA_SEED)
    group = rng.integers(0, 2, size=TVLA_TRACES).astype(np.uint8)       # 0 = fixed
    pts, rnd, delays = pool_inputs(TVLA_TRACES, TVLA_SEED + 1)
    pts[group == 0] = np.frombuffer(TVLA_FIXED_PLAINTEXT, dtype=np.uint8)
    data = load_or_simulate("tvla", d, pts, rnd, delays, work)
    traces = data["flips"].sum(axis=2, dtype=np.int32).astype(np.float64)
    t = metrics.tvla(traces, group, order=1)
    rest = np.abs(t[1:])                               # slot 0 = start edge
    cps = np.unique(np.geomspace(20, TVLA_TRACES, 30).astype(int))
    grow = [float(np.abs(metrics.tvla(traces[:n, 1:], group[:n])).max()) for n in cps]
    first = next((int(n) for n, v in zip(cps, grow) if v > metrics.TVLA_THRESHOLD), None)
    return {"t_per_slot": [round(float(v), 1) for v in t],
            "max_abs_t_start_edge": round(float(abs(t[0])), 1),
            "max_abs_t_other_slots": round(float(rest.max()), 1),
            "first_checkpoint_above_4_5_other_slots": first}


# --------------------------------------------------------------------------
# Figures
# --------------------------------------------------------------------------
def plot_attacks(results: dict, fig_dir: Path) -> None:
    fig, ax = plt.subplots(figsize=(6.5, 4.4))
    xs = np.array(D_VALUES) + 1
    for name, (label, color) in ATTACKS.items():
        th = [results[str(d)]["attacks"][name]["mangard_traces_per_byte"] for d in D_VALUES]
        ax.plot(xs, th, color=color, ls="--", lw=1)
        pts = [(x, results[str(d)]["attacks"][name].get("n90_per_byte"))
               for x, d in zip(xs, D_VALUES)]
        pts = [(x, y) for x, y in pts if y is not None]
        if pts:
            ax.plot(*zip(*pts), color=color, marker="o", lw=0, ms=6, label=label)
        else:
            ax.plot([], [], color=color, marker="o", lw=0, label=label)
    prof = [(x, results[str(d)].get("alignment", {}).get("profiled", {}).get("n90_per_byte"))
            for x, d in zip(xs, D_VALUES)]
    prof = [(x, y) for x, y in prof if y is not None]
    if prof:
        ax.plot(*zip(*prof), color=YELLOW, marker="D", lw=1, ms=5,
                label="round 10 after profiled realignment")
    ax.plot([], [], color=GREY, ls="--", lw=1, label="theory (dashed, same color)")
    ax.set_xscale("log", base=2)
    ax.set_yscale("log")
    ax.set_xticks(xs, [f"{d}" for d in D_VALUES])
    ax.set_xlabel("D, dummy rounds per block")
    ax.set_ylabel("N90 per key byte (traces)")
    ax.set_title("V1 on GHDL traces: traces needed per key byte", fontsize=10)
    ax.legend(loc="upper left", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m5_traces_needed.png", dpi=150)
    plt.close(fig)


def plot_tvla(tv: dict, fig_dir: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 3.8))
    for (d, res), color in zip(tv.items(), (TEAL, VIOLET)):
        t = np.abs(np.array(res["t_per_slot"]))
        ax.plot(np.arange(len(t)), t, color=color, marker="o", ms=3, lw=1.2, label=f"D = {d}")
    ax.axhline(metrics.TVLA_THRESHOLD, color=GREY, ls="--", lw=1, label="threshold 4.5")
    ax.set_yscale("log")
    ax.set_xlabel("slot (0 = start edge: plaintext register, no key)")
    ax.set_ylabel("|t|, fixed vs random")
    ax.set_title(f"TVLA order 1, {TVLA_TRACES} traces, no added noise", fontsize=10)
    ax.legend(loc="upper right", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m5_tvla.png", dpi=150)
    plt.close(fig)


def read_synthesis() -> dict:
    out = {}
    for d in D_VALUES:
        path = ROOT / "results" / f"synthesis_aes128_core_v1_MAX_DUMMY{d}.csv"
        if path.exists():
            rows = list(csv.DictReader(path.open(encoding="utf-8")))
            les = [int(r["logic_elements"]) for r in rows]
            fmax = [float(r["fmax_mhz"]) for r in rows]
            out[str(d)] = {"seeds": len(rows), "logic_elements_mean": round(float(np.mean(les))),
                           "registers": int(rows[0]["registers"]),
                           "fmax_mean_mhz": round(float(np.mean(fmax)), 1),
                           "fmax_std_mhz": round(float(np.std(fmax, ddof=1)), 1),
                           "latency_cycles": d + 12,
                           "throughput_mbit_s": round(float(np.mean(fmax)) * 128 / (d + 12), 1)}
    return out


def v0_synthesis() -> dict:
    rows = list(csv.DictReader((ROOT / "results" / "synthesis_aes128_core.csv").open(encoding="utf-8")))
    fmax = float(np.mean([float(r["fmax_mhz"]) for r in rows]))
    return {"logic_elements_mean": round(float(np.mean([int(r["logic_elements"]) for r in rows]))),
            "registers": int(rows[0]["registers"]), "fmax_mean_mhz": round(fmax, 1),
            "latency_cycles": 11, "throughput_mbit_s": round(fmax * 128 / 11, 1)}


def plot_cost(summary: dict, fig_dir: Path) -> None:
    syn, v0 = summary["synthesis"], summary["synthesis_v0"]
    ds = [d for d in D_VALUES if str(d) in syn]
    if not ds:
        return
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4))
    x = np.arange(len(ds))
    le = [syn[str(d)]["logic_elements_mean"] / v0["logic_elements_mean"] for d in ds]
    reg = [syn[str(d)]["registers"] / v0["registers"] for d in ds]
    thr = [syn[str(d)]["throughput_mbit_s"] / v0["throughput_mbit_s"] for d in ds]
    w = 0.27
    for off, vals, color, label in ((-w, le, TEAL, "logic elements"), (0, reg, VIOLET, "registers"),
                                    (w, thr, MAGENTA, "throughput")):
        bars = a1.bar(x + off, vals, w, color=color, label=label)
        a1.bar_label(bars, fmt="%.2f", fontsize=7, padding=1)
    a1.axhline(1.0, color=GREY, ls="--", lw=1)
    a1.text(len(ds) - 0.5, 1.0, "V0", color=GREY, fontsize=8, va="bottom", ha="right")
    a1.set_xticks(x, [f"D = {d}" for d in ds])
    a1.set_ylabel("relative to V0")
    a1.set_title("Cost of V1 (Quartus, Cyclone IV E, mean of 5 seeds)", fontsize=10)
    a1.legend(loc="upper center", ncol=3, frameon=False, fontsize=8.5)
    a1.set_ylim(0, max(le + reg + thr) * 1.32)

    ref = summary["attacks"]["0"]["attacks"]["round10_sum"]["mangard_traces_per_byte"]
    series = [("round10_sum", "integration (best unprofiled attack)", TEAL, "o"),
              ("profiled", "profiled realignment", YELLOW, "D")]
    for key, label, color, marker in series:
        pts = []
        for d in ds:
            res = summary["attacks"][str(d)]
            if key == "profiled":
                if d == 0:
                    n = ref
                else:
                    n = res["alignment"]["profiled"].get("mangard_traces_per_byte")
            else:
                n = res["attacks"][key]["mangard_traces_per_byte"]
            if n is not None:
                pts.append((syn[str(d)]["throughput_mbit_s"] / v0["throughput_mbit_s"], n / ref, d))
        a2.plot([p[0] for p in pts], [p[1] for p in pts], color=color, marker=marker, ms=5,
                label=label)
        for tx, ty, d in pts:
            a2.annotate(f"D={d}", (tx, ty), xytext=(4, 3), textcoords="offset points", fontsize=7)
    a2.set_yscale("log", base=2)
    a2.set_xlim(0.3, 1.0)
    a2.set_xlabel("throughput relative to V0")
    a2.set_ylabel("traces needed relative to D = 0 (theory)")
    a2.set_title("What the throughput buys", fontsize=10)
    a2.legend(loc="upper right", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m5_cost.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--experiments", type=int, default=100)
    parser.add_argument("--pool", type=int, default=POOL)
    parser.add_argument("--cost-only", action="store_true",
                        help="re-read the synthesis results into the JSON and redraw m5_cost.png")
    args = parser.parse_args()
    if args.cost_only:
        path = ROOT / "results" / "m5_dummy_rounds.json"
        summary = json.loads(path.read_text(encoding="utf-8"))
        summary["synthesis"], summary["synthesis_v0"] = read_synthesis(), v0_synthesis()
        plot_cost(summary, ROOT / "figures")
        path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"synthesis": summary["synthesis"], "v0": summary["synthesis_v0"]}))
        return 0

    work = ROOT / "build" / "m5"
    work.mkdir(parents=True, exist_ok=True)
    fig_dir, res_dir = ROOT / "figures", ROOT / "results"
    fig_dir.mkdir(exist_ok=True)
    res_dir.mkdir(exist_ok=True)

    summary = {"placements": placement_analysis(fig_dir)}
    print("placement analysis: " + json.dumps(summary["placements"]["random_start"]), flush=True)

    pts, rnd, delays = pool_inputs(args.pool, POOL_SEED)
    results = {}
    for d in D_VALUES:
        print(f"D = {d}", flush=True)
        data = load_or_simulate("pool", d, pts, rnd, delays, work)
        setup = attack_setup(data, d)
        res = {"pool": int(args.pool), "sim_seconds": round(float(data["sim_seconds"]), 1),
               "mean_flips_per_slot": [round(float(v), 1) for v in setup["_traces"].mean(axis=0)],
               "attacks": {}}
        for i, name in enumerate(ATTACKS):
            if name == "round10_single" and d == 0:
                res["attacks"][name] = dict(res["attacks"]["round10_sum"])   # one slot: same attack
                continue
            res["attacks"][name] = run_attack(setup, name, d, args.experiments, i)
        if d > 0:
            res["alignment"] = alignment(data, setup, d, args.experiments)
            print(f"  alignment: {json.dumps(res['alignment'])}", flush=True)
        results[str(d)] = res
    summary["attacks"] = results
    plot_attacks(results, fig_dir)

    summary["tvla"] = {str(d): tvla(d, work) for d in (D_VALUES[0], D_VALUES[-1])}
    print("TVLA: " + json.dumps({d: {k: v for k, v in r.items() if k != "t_per_slot"}
                                 for d, r in summary["tvla"].items()}), flush=True)
    plot_tvla(summary["tvla"], fig_dir)

    summary["synthesis"], summary["synthesis_v0"] = read_synthesis(), v0_synthesis()
    plot_cost(summary, fig_dir)
    summary["setup"] = {
        "secret_key": SECRET_KEY.hex(), "pool_seed": POOL_SEED,
        "experiment_seed": EXPERIMENT_SEED, "tvla_seed": TVLA_SEED, "align_seed": ALIGN_SEED,
        "noise": "none added: the trace is the total flips of the five data registers",
        "budget": f"{BUDGET_FACTOR} x Mangard per-byte estimate, at least {MIN_BUDGET}",
    }
    (res_dir / "m5_dummy_rounds.json").write_text(json.dumps(summary, indent=2) + "\n",
                                                  encoding="utf-8")
    print(f"written: {res_dir / 'm5_dummy_rounds.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
