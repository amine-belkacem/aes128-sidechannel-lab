"""Milestone 2: recover the AES key of the VHDL core from simulated power traces.

Pipeline:
  1. random plaintexts (fixed seed), fixed secret key
  2. GHDL runs tb_trace_dump: the state register is recorded on every edge
  3. every recorded value is checked against the Python model
  4. Hamming-distance traces (11 samples per encryption) + Gaussian noise
  5. CPA on the last round, 16 bytes, then key schedule inversion
  6. figures in figures/, numbers in results/m2_first_attack.json

    python scripts/m2_first_attack.py                 # 20 000 traces, sigma 0 and 8
    python scripts/m2_first_attack.py --traces 5000 --sigma 4

The attacker side (step 5) only uses the traces and the ciphertexts. The key
is used to generate the traces and, at the end, to score the attack.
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
from sca import aes_ref, cpa, leakage  # noqa: E402

# FIPS-197 appendix B key: public, so anyone can check the recovered value
SECRET_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PLAINTEXT_SEED = 2026
NOISE_SEED = 7
SHOWN_BYTE = 0                       # byte used in the single-byte figures

# project palette: teal for the right key, grey for wrong guesses
COLOR_CORRECT = "#1baf7a"
COLOR_SECOND = "#6250d6"
COLOR_WRONG = "#8a8986"

# Mangard (CT-RSA 2004): traces needed to tell rho from 0 at confidence 1 - alpha
Z_ALPHA = 3.719                      # alpha = 1e-4


def traces_needed_theory(rho: float) -> float:
    return 3 + 8 * (Z_ALPHA / math.log((1 + rho) / (1 - rho))) ** 2


def rho_theory(sigma: float) -> float:
    """Correlation of the correct guess in the HD model.

    The predicted byte flips HD ~ Binomial(8, 1/2), variance 2. The 15 other
    bytes of the register flip at the same time and are independent of the
    guess: 15 x 2 = 30 more units of variance (algorithmic noise), plus the
    Gaussian noise sigma^2. rho = sqrt(2 / (32 + sigma^2)).
    """
    return math.sqrt(2.0 / (32.0 + sigma ** 2))


def first_stable_success(result: cpa.CpaResult, k10: list) -> int | None:
    """Smallest checkpoint from which all 16 bytes are ranked first and stay first."""
    ranks_ok = np.array([[cpa.key_rank(result.history[m, j], k10[j]) == 0 for j in range(16)]
                         for m in range(len(result.checkpoints))]).all(axis=1)
    if not ranks_ok[-1]:
        return None
    m = len(ranks_ok) - 1
    while m > 0 and ranks_ok[m - 1]:
        m -= 1
    return int(result.checkpoints[m])


def generate_traces(n_traces: int, out_dir: Path) -> tuple[np.ndarray, np.ndarray, float]:
    ghdl = run_hdl_tests.find_ghdl()
    run_hdl_tests.analyze(ghdl)
    rng = np.random.default_rng(PLAINTEXT_SEED)
    pts = rng.integers(0, 256, size=(n_traces, 16), dtype=np.uint8)
    start = time.perf_counter()
    dump_path = run_hdl_tests.record_register_dump(ghdl, SECRET_KEY, pts, out_dir)
    sim_seconds = time.perf_counter() - start
    dump = leakage.read_register_dump(dump_path)
    leakage.verify_against_model(dump, SECRET_KEY)
    print(f"register dump verified against the Python model ({len(dump)} encryptions)")
    return leakage.hamming_distance_traces(dump.registers), dump.ciphertexts, sim_seconds


def plot_single_byte(results: dict, k10: list, out_dir: Path) -> None:
    j = SHOWN_BYTE
    sigmas = sorted(results)
    noisy = sigmas[-1]
    res = results[noisy]

    # 1) |rho| at the last-round sample for the 256 guesses
    rho = np.abs(res.correlation[j, :, leakage.LAST_ROUND_SAMPLE])
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ax.bar(np.arange(256), rho, width=1.0, color=COLOR_WRONG, label="wrong guesses")
    ax.bar([k10[j]], [rho[k10[j]]], width=3.0, color=COLOR_CORRECT,
           label=f"correct guess 0x{k10[j]:02x}")
    ax.annotate(f"|ρ| = {rho[k10[j]]:.3f}", (k10[j], rho[k10[j]]),
                xytext=(-8, -2), textcoords="offset points", ha="right", va="top", fontsize=9)
    ax.set_xlim(-2, 258)
    ax.set_ylim(0, rho.max() * 1.15)
    ax.set_xlabel(f"guess for byte {j} of the last round key")
    ax.set_ylabel("|correlation| (last-round edge)")
    ax.set_title(f"CPA, byte {j}: {res.checkpoints[-1]} traces, noise σ = {noisy:g}")
    ax.legend(loc="upper left", frameon=False)
    fig.tight_layout()
    fig.savefig(out_dir / "m2_correlation_vs_guess.png", dpi=150)
    plt.close(fig)

    # 2) max |rho| versus number of traces, all guesses
    fig, ax = plt.subplots(figsize=(8, 3.6))
    hist = res.history[:, j, :]
    for g in range(256):
        if g != k10[j]:
            ax.plot(res.checkpoints, hist[:, g], color=COLOR_WRONG, lw=0.5, alpha=0.35)
    ax.plot(res.checkpoints, hist[:, k10[j]], color=COLOR_CORRECT, lw=2.2,
            label=f"correct guess 0x{k10[j]:02x}")
    ax.plot([], [], color=COLOR_WRONG, lw=1, label="255 wrong guesses")
    ax.axhline(rho_theory(noisy), color=COLOR_SECOND, ls="--", lw=1.2,
               label=f"theory √(2/(32+σ²)) = {rho_theory(noisy):.3f}")
    ax.set_xscale("log")
    ax.set_xlabel("number of traces")
    ax.set_ylabel("max |correlation| over the 11 samples")
    ax.set_title(f"Byte {j}: the correct guess separates from the others (σ = {noisy:g})")
    ax.legend(loc="upper right", frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(out_dir / "m2_correlation_vs_traces.png", dpi=150)
    plt.close(fig)

    # 3) correlation of the correct guess along the trace: only the last edge leaks
    fig, ax = plt.subplots(figsize=(8, 3.4))
    samples = np.arange(leakage.SAMPLES_PER_TRACE)
    corr = res.correlation[j, k10[j], :]
    ax.plot(samples, corr, marker="o", color=COLOR_CORRECT, label=f"correct guess 0x{k10[j]:02x}")
    wrong = np.delete(res.correlation[j], k10[j], axis=0)
    ax.fill_between(samples, wrong.min(axis=0), wrong.max(axis=0), color=COLOR_WRONG, alpha=0.3,
                    label="range of the 255 wrong guesses")
    ax.set_xticks(samples, ["load"] + [f"R{r}" for r in range(1, 11)])
    ax.set_xlabel("clock edge")
    ax.set_ylabel("correlation")
    ax.set_title("Where the leak is: the round 9 → round 10 register update")
    ax.legend(loc="upper left", frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(out_dir / "m2_correlation_vs_edge.png", dpi=150)
    plt.close(fig)


def plot_all_bytes(results: dict, k10: list, out_dir: Path) -> None:
    sigma = sorted(results)[-1]
    res = results[sigma]
    scores = np.abs(res.correlation).max(axis=2)              # (16, 256)
    correct = np.array([scores[j, k10[j]] for j in range(16)])
    best_wrong = np.array([np.delete(scores[j], k10[j]).max() for j in range(16)])
    x = np.arange(16)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ax.bar(x - 0.2, correct, 0.4, color=COLOR_CORRECT, label="correct guess")
    ax.bar(x + 0.2, best_wrong, 0.4, color=COLOR_WRONG, label="best wrong guess")
    for xi, v in zip(x, correct):
        ax.text(xi - 0.2, v + 0.004, f"{v:.2f}", ha="center", fontsize=7, rotation=90)
    ax.set_xticks(x)
    ax.set_ylim(0, correct.max() * 1.35)
    ax.set_xlabel("key byte")
    ax.set_ylabel("max |correlation|")
    ax.set_title(f"All 16 bytes, {res.checkpoints[-1]} traces, σ = {sigma:g}")
    ax.legend(loc="upper center", ncol=2, frameon=False)
    fig.tight_layout()
    fig.savefig(out_dir / "m2_all_bytes.png", dpi=150)
    plt.close(fig)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--traces", type=int, default=20_000)
    parser.add_argument("--sigma", type=float, nargs="+", default=[0.0, 8.0])
    args = parser.parse_args()
    if args.traces < 100:
        parser.error("--traces must be >= 100")

    work = ROOT / "build" / "m2"
    fig_dir = ROOT / "figures"
    res_dir = ROOT / "results"
    fig_dir.mkdir(exist_ok=True)
    res_dir.mkdir(exist_ok=True)

    clean, ciphertexts, sim_seconds = generate_traces(args.traces, work)
    k10 = aes_ref.expand_key(list(SECRET_KEY))[10]
    checkpoints = np.unique(np.geomspace(10, args.traces, 60).astype(int))

    noise_rng = np.random.default_rng(NOISE_SEED)
    results, summary = {}, {}
    for sigma in args.sigma:
        traces = leakage.add_gaussian_noise(clean, sigma, noise_rng)
        res = cpa.cpa_last_round(traces, ciphertexts, checkpoints)
        results[sigma] = res
        recovered = bytes(res.master_key())
        correct_bytes = int(sum(int(g == k) for g, k in zip(res.best_guess, k10)))
        rho_correct = float(np.mean([abs(res.correlation[j, k10[j], leakage.LAST_ROUND_SAMPLE])
                                     for j in range(16)]))
        summary[f"sigma={sigma:g}"] = {
            "traces": args.traces,
            "recovered_round_key_10": bytes(res.last_round_key()).hex(),
            "recovered_master_key": recovered.hex(),
            "key_recovered": recovered == SECRET_KEY,
            "correct_k10_bytes": correct_bytes,
            "mean_rho_correct_last_edge": round(rho_correct, 4),
            "rho_theory": round(rho_theory(sigma), 4),
            "traces_needed_theory_per_byte": round(traces_needed_theory(rho_theory(sigma))),
            "first_checkpoint_all_16_bytes_ranked_first_this_run": first_stable_success(res, k10),
        }
        print(f"\nsigma = {sigma:g}: " + json.dumps(summary[f"sigma={sigma:g}"], indent=2))

    plot_single_byte(results, k10, fig_dir)
    plot_all_bytes(results, k10, fig_dir)
    summary["setup"] = {
        "secret_key": SECRET_KEY.hex(),
        "plaintext_seed": PLAINTEXT_SEED,
        "noise_seed": NOISE_SEED,
        "ghdl_dump_seconds": round(sim_seconds, 1),
        "note": "first_checkpoint_* is a single run, not a success rate (that is milestone 3)",
    }
    (res_dir / "m2_first_attack.json").write_text(json.dumps(summary, indent=2) + "\n",
                                                  encoding="utf-8")
    print(f"\nfigures in {fig_dir}, numbers in {res_dir / 'm2_first_attack.json'}")
    return 0 if all(v["key_recovered"] for k, v in summary.items() if k.startswith("sigma")) else 1


if __name__ == "__main__":
    sys.exit(main())
