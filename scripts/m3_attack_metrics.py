"""Milestone 3: measure the attack like an evaluation lab would.

Part A, attack metrics. One large pool of noise-free traces is simulated
with GHDL once. For each noise level sigma, 100 independent experiments
draw traces from the pool, add fresh noise and run the CPA. From the ranks
of the correct key bytes I get the success rate, the guessing entropy and
N90 (traces for a 90 % full-key success rate) with a bootstrap 95 % interval,
and I compare N90 with the theory.

Part B, leakage assessment (TVLA). A second GHDL run interleaves a fixed
plaintext and random plaintexts at random, and a Welch t-test compares the
two groups clock edge by clock edge. A random-vs-random split of the same
traces is the control: it must stay below 4.5.

    python scripts/m3_attack_metrics.py                  # full run (~15 min)
    python scripts/m3_attack_metrics.py --experiments 20 --pool 50000   # quick look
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

import run_hdl_tests  # noqa: E402
from sca import aes_ref, evaluation, leakage, metrics  # noqa: E402

SECRET_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
POOL_SEED = 3001
EXPERIMENT_SEED = 3002
TVLA_SEED = 3003
TVLA_FIXED_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")  # FIPS-197 C.1

SIGNAL_VARIANCE = 2.0            # variance of the predicted byte flips, Binomial(8, 1/2)
ALGORITHMIC_VARIANCE = 30.0      # the 15 other register bytes flipping on the same edge
Z_ALPHA = 3.719                  # Mangard 2004, alpha = 1e-4
BUDGET_FACTOR = 5                # traces per experiment = 5 x the per-byte theory
MIN_BUDGET = 1000
N_CHECKPOINTS = 120              # about 6 % between checkpoints at the largest budget

# project palette, in the required order (blue only once the others are used)
SERIES_COLORS = ["#1baf7a", "#6250d6", "#e87ba4", "#eda100", "#008300", "#2a78d6", "#eb6834"]
GREY = "#8a8986"


def rho_theory(sigma: float) -> float:
    return math.sqrt(SIGNAL_VARIANCE / (SIGNAL_VARIANCE + ALGORITHMIC_VARIANCE + sigma ** 2))


def traces_theory(sigma: float) -> float:
    rho = rho_theory(sigma)
    return 3 + 8 * (Z_ALPHA / math.log((1 + rho) / (1 - rho))) ** 2


# --------------------------------------------------------------------------
# Trace generation with GHDL
# --------------------------------------------------------------------------
def simulate(plaintexts: np.ndarray, work: Path) -> tuple[np.ndarray, np.ndarray, float]:
    ghdl = run_hdl_tests.find_ghdl()
    run_hdl_tests.analyze(ghdl)
    start = time.perf_counter()
    dump_path = run_hdl_tests.record_register_dump(ghdl, SECRET_KEY, plaintexts, work)
    seconds = time.perf_counter() - start
    dump = leakage.read_register_dump(dump_path)
    if not np.array_equal(dump.plaintexts, plaintexts):
        raise RuntimeError("the dump does not follow the input plaintexts")
    leakage.verify_against_model(dump, SECRET_KEY)
    print(f"{len(dump)} encryptions simulated in {seconds:.0f} s, all register values "
          f"match the Python model", flush=True)
    dump_path.unlink()                     # large text file, the npz cache keeps what matters
    return leakage.hamming_distance_traces(dump.registers), dump.ciphertexts, seconds


def load_or_simulate(name: str, plaintexts: np.ndarray, work: Path) -> dict:
    cache = work / f"{name}.npz"
    if cache.exists():
        data = np.load(cache)
        if np.array_equal(data["plaintexts"], plaintexts):
            print(f"using cached {cache}")
            return {k: data[k] for k in data.files}
    clean, ct, seconds = simulate(plaintexts, work / name)
    np.savez_compressed(cache, plaintexts=plaintexts, clean=clean, ciphertexts=ct,
                        sim_seconds=seconds)
    return {"plaintexts": plaintexts, "clean": clean, "ciphertexts": ct, "sim_seconds": seconds}


# --------------------------------------------------------------------------
# Part A: success rate and N90
# --------------------------------------------------------------------------
def attack_metrics(pool: dict, sigmas: list[float], n_experiments: int, work: Path) -> dict:
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    clean, ct = pool["clean"], pool["ciphertexts"]
    n_pool = clean.shape[0]
    measured_var = float(clean[:, leakage.LAST_ROUND_SAMPLE].var())
    out = {"pool_traces": n_pool, "experiments": n_experiments,
           "measured_variance_last_edge_noise_free": round(measured_var, 3), "levels": {}}
    curves = {}
    for i, sigma in enumerate(sigmas):
        n_max = min(n_pool, max(MIN_BUDGET, math.ceil(BUDGET_FACTOR * traces_theory(sigma))))
        cps = np.unique(np.geomspace(10, n_max, N_CHECKPOINTS).astype(int))
        start = time.perf_counter()
        ranks = evaluation.run_cpa_experiments(clean, ct, k10, sigma, n_experiments, cps,
                                               seed=EXPERIMENT_SEED, sigma_index=i)
        elapsed = time.perf_counter() - start
        np.savez_compressed(work / f"ranks_sigma{sigma:g}.npz", ranks=ranks, checkpoints=cps)

        full = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=False, seed=i)
        byte = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=True, seed=100 + i)
        theory = traces_theory(sigma)
        level = {
            "sigma": sigma,
            "total_variance": SIGNAL_VARIANCE + ALGORITHMIC_VARIANCE + sigma ** 2,
            "rho_theory": round(rho_theory(sigma), 4),
            "traces_per_experiment": int(n_max),
            "n90_full_key": full.value,
            "n90_full_key_ci95": [full.ci_low, full.ci_high],
            "n90_per_byte": byte.value,
            "n90_per_byte_ci95": [byte.ci_low, byte.ci_high],
            "mangard_traces_per_byte": round(theory),
            "ratio_n90_full_over_mangard": None if full.value is None else round(full.value / theory, 2),
            "ratio_n90_byte_over_mangard": None if byte.value is None else round(byte.value / theory, 2),
            "final_success_rate_full_key": float(metrics.success_rate_full_key(ranks)[-1]),
            "seconds": round(elapsed, 1),
        }
        out["levels"][f"{sigma:g}"] = level
        curves[sigma] = (cps, metrics.success_rate_full_key(ranks),
                         metrics.guessing_entropy_bits(ranks))
        print(f"sigma {sigma:g}: " + json.dumps(level), flush=True)
    return out, curves


def plot_attack(curves: dict, summary: dict, fig_dir: Path) -> None:
    sigmas = sorted(curves)
    # success rate
    fig, ax = plt.subplots(figsize=(8, 4))
    for color, sigma in zip(SERIES_COLORS, sigmas):
        cps, sr, _ = curves[sigma]
        ax.step(cps, sr, where="post", color=color, lw=1.8, label=f"σ = {sigma:g}")
    ax.axhline(0.9, color=GREY, ls="--", lw=1)
    ax.text(11, 0.91, "90 %", color=GREY, fontsize=9, va="bottom")
    ax.set_xscale("log")
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("number of traces")
    ax.set_ylabel("success rate, full 128-bit key")
    ax.set_title(f"Success rate over {summary['experiments']} experiments per noise level")
    ax.legend(loc="lower right", frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(fig_dir / "m3_success_rate.png", dpi=150)
    plt.close(fig)

    # guessing entropy
    fig, ax = plt.subplots(figsize=(8, 4))
    for color, sigma in zip(SERIES_COLORS, sigmas):
        cps, _, ge = curves[sigma]
        ax.step(cps, ge, where="post", color=color, lw=1.8, label=f"σ = {sigma:g}")
    # a uniformly random rank gives mean log2(rank + 1) = (1/256) sum log2(k), k = 1..256
    random_ge = float(np.mean(np.log2(np.arange(1, 257))))
    ax.axhline(random_ge, color=GREY, ls="--", lw=1)
    ax.text(11, random_ge + 0.1, f"random guess: {random_ge:.2f} bits", color=GREY, fontsize=9)
    ax.set_ylim(-0.2, 7.3)
    ax.set_xscale("log")
    ax.set_xlabel("number of traces")
    ax.set_ylabel("guessing entropy, mean log2(rank + 1)")
    ax.set_title(f"Remaining uncertainty per key byte ({random_ge:.2f} bits = nothing learned, 0 = found)")
    ax.legend(loc="upper right", frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(fig_dir / "m3_guessing_entropy.png", dpi=150)
    plt.close(fig)

    # N90 against total variance, with theory
    levels = [summary["levels"][f"{s:g}"] for s in sigmas]
    x = np.array([lv["total_variance"] for lv in levels])
    fig, ax = plt.subplots(figsize=(8, 4.2))
    for key, ci_key, color, marker, label in [
            ("n90_full_key", "n90_full_key_ci95", SERIES_COLORS[0], "o", "measured, full key (SR ≥ 90 %)"),
            ("n90_per_byte", "n90_per_byte_ci95", SERIES_COLORS[1], "s", "measured, per byte (SR ≥ 90 %)")]:
        pts = [(xi, lv[key], lv[ci_key]) for xi, lv in zip(x, levels) if lv[key] is not None]
        if not pts:
            continue
        xs = np.array([p[0] for p in pts])
        ys = np.array([p[1] for p in pts], dtype=float)
        lo = np.array([p[2][0] if p[2][0] is not None else p[1] for p in pts], dtype=float)
        hi = np.array([p[2][1] if p[2][1] is not None else p[1] for p in pts], dtype=float)
        ax.errorbar(xs, ys, yerr=[ys - lo, hi - ys], fmt=marker, color=color, capsize=3,
                    label=label + ", 95 % bootstrap CI")
    xs_line = np.geomspace(x.min(), x.max(), 100)
    th = [traces_theory(math.sqrt(max(v - SIGNAL_VARIANCE - ALGORITHMIC_VARIANCE, 0.0)))
          for v in xs_line]
    ax.plot(xs_line, th, color=GREY, ls="--", lw=1.4, label="Mangard 2004, one byte, α = 10⁻⁴")
    for xi, lv in zip(x, levels):
        ax.annotate(f"σ={lv['sigma']:g}", (xi, lv["mangard_traces_per_byte"]),
                    xytext=(0, -14), textcoords="offset points", ha="center", fontsize=8,
                    color=GREY)
    ax.set_xscale("log")
    ax.set_yscale("log")
    low = min(lv["mangard_traces_per_byte"] for lv in levels)
    ax.set_ylim(low / 1.6, None)
    ax.set_xlim(x.min() / 1.15, x.max() * 1.15)
    ax.set_xlabel("total variance of the last-edge sample: 2 (signal) + 30 (other bytes) + σ²")
    ax.set_ylabel("traces needed")
    ax.set_title("Traces needed grow linearly with the noise variance")
    ax.legend(loc="upper left", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m3_n90_vs_noise.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
# Part B: TVLA
# --------------------------------------------------------------------------
def tvla_experiment(n_traces: int, sigma: float, work: Path, fig_dir: Path) -> dict:
    rng = np.random.default_rng(TVLA_SEED)
    group = rng.integers(0, 2, size=n_traces).astype(np.uint8)     # 1 = random, 0 = fixed
    pts = rng.integers(0, 256, size=(n_traces, 16), dtype=np.uint8)
    pts[group == 0] = np.frombuffer(TVLA_FIXED_PLAINTEXT, dtype=np.uint8)
    data = load_or_simulate("tvla", pts, work)
    traces = leakage.add_gaussian_noise(data["clean"], sigma, rng)

    t_fixed_random = metrics.tvla(traces, group, order=1)
    random_idx = np.flatnonzero(group == 1)
    split = rng.integers(0, 2, size=random_idx.size)
    t_control = metrics.tvla(traces[random_idx], split, order=1)

    # max |t| as traces accumulate, for both tests
    cps = np.unique(np.geomspace(20, n_traces, 30).astype(int))
    grow_fr = [np.abs(metrics.tvla(traces[:n], group[:n])).max() for n in cps]
    rnd_cps = [n for n in cps if n <= random_idx.size]
    grow_ctl = [np.abs(metrics.tvla(traces[random_idx[:n]], split[:n])).max() for n in rnd_cps]

    labels = ["load"] + [f"R{r}" for r in range(1, 11)]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4))
    edges = np.arange(len(labels))
    ax1.bar(edges - 0.2, t_fixed_random, 0.4, color=SERIES_COLORS[0], label="fixed vs random")
    ax1.bar(edges + 0.2, t_control, 0.4, color=GREY, label="random vs random (control)")
    for th in (metrics.TVLA_THRESHOLD, -metrics.TVLA_THRESHOLD):
        ax1.axhline(th, color=SERIES_COLORS[1], ls="--", lw=1)
    ax1.text(len(labels) - 0.5, metrics.TVLA_THRESHOLD, "±4.5", color=SERIES_COLORS[1],
             fontsize=9, va="bottom", ha="right")
    ax1.set_yscale("symlog", linthresh=10)
    ax1.set_xticks(edges, labels)
    ax1.set_xlabel("clock edge")
    ax1.set_ylabel("Welch t (symlog scale)")
    ax1.set_title(f"V0, order 1, {n_traces} traces, σ = {sigma:g}")
    ax1.legend(loc="lower left", frameon=False, fontsize=8.5)

    ax2.plot(cps, grow_fr, color=SERIES_COLORS[0], marker="o", ms=3, label="fixed vs random")
    ax2.plot(rnd_cps, grow_ctl, color=GREY, marker="o", ms=3, label="random vs random (control)")
    ax2.axhline(metrics.TVLA_THRESHOLD, color=SERIES_COLORS[1], ls="--", lw=1, label="threshold 4.5")
    ax2.set_xscale("log")
    ax2.set_yscale("log")
    ax2.set_xlabel("number of traces")
    ax2.set_ylabel("max |t| over the 11 edges")
    ax2.set_title("The fixed-vs-random statistic keeps growing")
    ax2.legend(loc="upper left", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m3_tvla.png", dpi=150)
    plt.close(fig)

    first_fail = next((int(n) for n, t in zip(cps, grow_fr) if t > metrics.TVLA_THRESHOLD), None)
    return {
        "traces": n_traces, "sigma": sigma,
        "fixed_plaintext": TVLA_FIXED_PLAINTEXT.hex(),
        "fixed_group_size": int((group == 0).sum()),
        "t_fixed_vs_random_per_edge": [round(float(v), 1) for v in t_fixed_random],
        "t_control_per_edge": [round(float(v), 2) for v in t_control],
        "max_abs_t_control": round(float(np.abs(t_control).max()), 2),
        "first_checkpoint_above_4_5": first_fail,
        "verdict": "leaks" if np.abs(t_fixed_random).max() > metrics.TVLA_THRESHOLD else "passes",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pool", type=int, default=250_000)
    parser.add_argument("--experiments", type=int, default=100)
    parser.add_argument("--sigmas", type=float, nargs="+", default=[0, 2, 4, 8, 16, 32])
    parser.add_argument("--tvla-traces", type=int, default=40_000)
    parser.add_argument("--tvla-sigma", type=float, default=8.0)
    args = parser.parse_args()
    if len(args.sigmas) > len(SERIES_COLORS):
        parser.error(f"at most {len(SERIES_COLORS)} noise levels")

    work = ROOT / "build" / "m3"
    work.mkdir(parents=True, exist_ok=True)
    fig_dir = ROOT / "figures"
    res_dir = ROOT / "results"
    fig_dir.mkdir(exist_ok=True)
    res_dir.mkdir(exist_ok=True)

    rng = np.random.default_rng(POOL_SEED)
    pool_pts = rng.integers(0, 256, size=(args.pool, 16), dtype=np.uint8)
    pool = load_or_simulate("pool", pool_pts, work)

    summary, curves = attack_metrics(pool, sorted(args.sigmas), args.experiments, work)
    summary["pool_simulation_seconds"] = round(float(pool["sim_seconds"]), 1)
    plot_attack(curves, summary, fig_dir)

    summary["tvla"] = tvla_experiment(args.tvla_traces, args.tvla_sigma, work, fig_dir)
    print("TVLA: " + json.dumps(summary["tvla"]), flush=True)

    summary["setup"] = {
        "secret_key": SECRET_KEY.hex(), "pool_seed": POOL_SEED,
        "experiment_seed": EXPERIMENT_SEED, "tvla_seed": TVLA_SEED,
        "budget": f"{BUDGET_FACTOR} x Mangard per-byte estimate, at least {MIN_BUDGET}",
        "note": ("experiments draw from one pool without replacement inside an experiment; "
                 "two experiments can share plaintexts, but their noise is independent"),
    }
    (res_dir / "m3_attack_metrics.json").write_text(json.dumps(summary, indent=2) + "\n",
                                                    encoding="utf-8")
    print(f"written: {res_dir / 'm3_attack_metrics.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
