"""Milestone 4: CPA on real power traces of an FPGA AES (not my core).

Dataset: REASSURE "AES-128 32bit FPGA" (UCLouvain, Zenodo
doi:10.5281/zenodo.2541682, CC BY 4.0), Spartan-6 on a Sakura-G board,
iterative AES with a 32-bit datapath.

Method, with a strict split between choosing and judging:
  1. file 0 only (20 000 traces, key known): compare the single-byte
     leakage models of sca/cpa.py, then map the Hamming distance between the
     S-box outputs of every pair of bytes. Choose 8 disjoint pairs and one
     narrow window per pair.
  2. files 1-4 only (80 000 traces), everything frozen:
       a. baseline: best single-byte model, one attack with all 80 000 traces;
       b. two-byte CPA: 100 experiments, success rate, guessing entropy, N90.
  3. per pair: N90 measured on files 1-4 against Mangard's estimate computed
     from the correlation measured on file 0.

    python scripts/m4_real_traces.py            # downloads ~121 MB on first run (~25 min)

The traces go to build/reassure/ (git-ignored) and are never committed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import time
import urllib.request
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

from sca import aes_ref, cpa, metrics, pairwise, reassure  # noqa: E402
from sca.leakage import HW8  # noqa: E402

DATA_DIR = ROOT / "build" / "reassure"
ZENODO = "https://zenodo.org/api/records/2541682/files/{name}/content"
FILES = {   # name -> MD5 published by Zenodo
    "REASSURE_H2020_731591_traces_aes128_32bit_0.mat": "80dc44d7f2a81efcd39aaf0d0a6aea8b",
    "REASSURE_H2020_731591_traces_aes128_32bit_1.mat": "44425e2ccfabe7217cf3a490cfb17fde",
    "REASSURE_H2020_731591_traces_aes128_32bit_2.mat": "053f6be5feb653af1e6858f0f2c449e2",
    "REASSURE_H2020_731591_traces_aes128_32bit_3.mat": "a159e163b0009b1c345f6683af2b5e28",
    "REASSURE_H2020_731591_traces_aes128_32bit_4.mat": "ffbb0d3af0f54a63369d57becfad4fd0",
}
SELECTION_FILE = "REASSURE_H2020_731591_traces_aes128_32bit_0.mat"

EXPERIMENT_SEED = 4001
N_EXPERIMENTS = 100
N_MAX = 1500                 # traces per experiment, about 5x the N90 of a first trial run
N_CHECKPOINTS = 60
PAIR_HALF_WINDOW = 15        # samples on each side of a pair's peak (about one clock cycle)
SINGLE_BYTE_MARGIN = 25
Z_ALPHA = 3.719              # Mangard 2004, alpha = 1e-4

TEAL, VIOLET, MAGENTA, GREY = "#1baf7a", "#6250d6", "#e87ba4", "#8a8986"


# --------------------------------------------------------------------------
def md5(path: Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_data() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for name, expected in FILES.items():
        path = DATA_DIR / name
        if not path.exists():
            print(f"downloading {name} from Zenodo ...", flush=True)
            urllib.request.urlretrieve(ZENODO.format(name=name), path)
        got = md5(path)
        if got != expected:
            raise RuntimeError(f"ECHEC MD5 of {name}: obtenu {got}, attendu {expected}")
    print(f"{len(FILES)} files present, MD5 verified")


def traces_theory(rho: float) -> float:
    rho = min(abs(rho), 0.999)
    return 3 + 8 * (Z_ALPHA / math.log((1 + rho) / (1 - rho))) ** 2


def standardized(traces: np.ndarray) -> np.ndarray:
    t = traces.astype(np.float64)
    t -= t.mean(axis=0)
    return t / np.linalg.norm(t, axis=0)


def corr_with(model_values: np.ndarray, ts: np.ndarray) -> np.ndarray:
    h = model_values.astype(np.float64)
    h -= h.mean()
    return (h @ ts) / np.linalg.norm(h)


# --------------------------------------------------------------------------
# 1. selection, file 0
# --------------------------------------------------------------------------
def single_byte_selection(sel: reassure.RealTraces) -> dict:
    round_keys = aes_ref.expand_key(list(sel.key))
    t = sel.traces.astype(np.float64)
    out = {}
    for name, model in cpa.LEAKAGE_MODELS.items():
        inputs = sel.plaintexts if model.round_key == 0 else sel.ciphertexts
        kb = round_keys[model.round_key]
        ranks, peaks, curves = [], [], []
        for j in range(16):
            acc = cpa.CpaAccumulator(t.shape[1])
            acc.update(model(inputs, j), t)
            rho = acc.correlation()
            scores = np.abs(rho).max(axis=1)
            ranks.append(cpa.key_rank(scores, kb[j]))
            peaks.append(float(scores[kb[j]]))
            curves.append(rho[kb[j]])
        out[name] = {"model": model, "ranks": ranks, "bytes_ranked_first": int(np.sum(np.array(ranks) == 0)),
                     "mean_peak_rho": float(np.mean(peaks)), "curves": np.array(curves)}
        print(f"  {name:38s} {out[name]['bytes_ranked_first']:2d}/16 bytes ranked first", flush=True)
    return out


def pair_map(sel: reassure.RealTraces, ts: np.ndarray) -> tuple[np.ndarray, np.ndarray, dict]:
    s = cpa.SBOX[sel.plaintexts ^ np.frombuffer(sel.key, dtype=np.uint8)[None, :]]
    strength = np.zeros((16, 16))
    peak = np.zeros((16, 16), dtype=int)
    curves = {}
    for a in range(16):
        for b in range(a + 1, 16):
            r = corr_with(HW8[s[:, a] ^ s[:, b]], ts)
            strength[a, b] = strength[b, a] = np.abs(r).max()
            peak[a, b] = peak[b, a] = int(np.abs(r).argmax())
            curves[(a, b)] = r
    return strength, peak, curves


# --------------------------------------------------------------------------
# figures
# --------------------------------------------------------------------------
def plot_location(sel, single, best, pairs, windows, pair_curves, fig_dir: Path) -> None:
    fig, ax = plt.subplots(3, 1, figsize=(11, 7.5), sharex=True,
                           gridspec_kw={"height_ratios": [1.1, 1, 1]})
    x = np.arange(sel.traces.shape[1])
    ax[0].plot(x, sel.traces.mean(axis=0), color=GREY, lw=0.7)
    ax[0].set_ylabel("mean trace (ADC units)")
    ax[0].set_title("REASSURE AES-128 on Spartan-6, file 0 (20 000 traces): where the key leaks")
    thr = 5.0 / math.sqrt(len(sel))
    for j in range(16):
        ax[1].plot(x, single[best]["curves"][j], color=TEAL, lw=0.5)
    ax[1].text(0.01, 0.95, f"one byte, {best}: {single[best]['bytes_ranked_first']}/16 bytes "
                           f"ranked first", transform=ax[1].transAxes, fontsize=9, va="top")
    for (a, b), (w0, w1) in zip(pairs, windows):
        ax[2].plot(x, pair_curves[(a, b)], color=VIOLET, lw=0.6)
        ax[2].axvspan(w0, w1 - 1, color=VIOLET, alpha=0.10, lw=0)
    ax[2].text(0.01, 0.95, "two bytes, HD(SBOX(P[a]^Ka), SBOX(P[b]^Kb)), the 8 chosen pairs "
                           "(shaded: attack windows)", transform=ax[2].transAxes, fontsize=9, va="top")
    for a in ax[1:]:
        a.axhline(thr, color=GREY, ls="--", lw=0.8)
        a.axhline(-thr, color=GREY, ls="--", lw=0.8)
        a.set_ylabel("ρ, correct key")
    # same scale on both panels: the gap in strength is the message
    low = min(single[best]["curves"].min(), min(c.min() for c in pair_curves.values()))
    high = max(single[best]["curves"].max(), max(pair_curves[p].max() for p in pairs))
    for a in ax[1:]:
        a.set_ylim(low - 0.03, high + 0.06)
    ax[2].set_xlabel("sample (125 MS/s, 31.25 samples per clock cycle)")
    fig.tight_layout()
    fig.savefig(fig_dir / "m4_leakage_location.png", dpi=150)
    plt.close(fig)


def plot_pair_map(strength, pairs, fig_dir: Path) -> None:
    cmap = LinearSegmentedColormap.from_list("white_teal", ["#ffffff", TEAL, "#0b5e40"])
    fig, ax = plt.subplots(figsize=(6.6, 5.8))
    im = ax.imshow(strength, cmap=cmap, vmin=0, vmax=max(0.55, strength.max()))
    chosen = {frozenset(p) for p in pairs}
    for a in range(16):
        for b in range(16):
            if a != b and strength[a, b] >= 0.09:
                bold = frozenset((a, b)) in chosen
                ax.text(b, a, f"{strength[a, b]:.2f}"[1:], ha="center", va="center", fontsize=6.5,
                        color="white" if strength[a, b] > 0.3 else "black",
                        fontweight="bold" if bold else "normal")
    for a, b in pairs:
        for (r, c) in ((a, b), (b, a)):
            ax.add_patch(plt.Rectangle((c - 0.5, r - 0.5), 1, 1, fill=False, ec=VIOLET, lw=1.6))
    ax.set_xticks(range(16))
    ax.set_yticks(range(16))
    ax.set_xlabel("key byte b")
    ax.set_ylabel("key byte a")
    ax.set_title("|ρ| of HD(SBOX(P[a]^Ka), SBOX(P[b]^Kb)), file 0\n"
                 "violet boxes: the 8 pairs used by the attack", fontsize=10)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="max |ρ| over the trace")
    fig.tight_layout()
    fig.savefig(fig_dir / "m4_pair_map.png", dpi=150)
    plt.close(fig)


def plot_attack(cps, ranks, pairs, n_theory, n_measured, fig_dir: Path, n_exp: int) -> None:
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4))
    a1.step(cps, metrics.success_rate_full_key(ranks), where="post", color=TEAL, lw=2,
            label="full 128-bit key")
    a1.step(cps, metrics.success_rate_per_byte(ranks), where="post", color=VIOLET, lw=1.5,
            label="per pair (average of 8)")
    a1.axhline(0.9, color=GREY, ls="--", lw=1)
    a1.set_xscale("log")
    a1.set_ylim(-0.02, 1.02)
    a1.set_xlabel("number of traces")
    a1.set_ylabel("success rate")
    a1.set_title(f"Two-byte CPA on real traces (files 1-4), {n_exp} experiments", fontsize=10)
    a1b = a1.twinx()
    ge = np.mean(np.log2(ranks.astype(np.float64) + 1.0), axis=(0, 2)) / 2.0
    a1b.step(cps, ge, where="post", color=MAGENTA, lw=1.2, label="guessing entropy")
    a1b.set_ylabel("guessing entropy (bits per key byte)", color=MAGENTA)
    a1b.tick_params(axis="y", colors=MAGENTA)
    h1, l1 = a1.get_legend_handles_labels()
    h2, l2 = a1b.get_legend_handles_labels()
    a1.legend(h1 + h2, l1 + l2, loc="center left", frameon=False, fontsize=8.5)

    pts = [(t, m, p) for t, m, p in zip(n_theory, n_measured, pairs) if m is not None]
    th = np.array([p[0] for p in pts])
    me = np.array([p[1] for p in pts], dtype=float)
    lim = [min(th.min(), me.min()) / 1.5, max(th.max(), me.max()) * 1.5]
    a2.plot(lim, lim, color=GREY, ls="--", lw=1, label="measured = theory")
    a2.scatter(th, me, color=TEAL, zorder=3, label="one key-byte pair")
    seen = set()
    for t, m, (a, b) in sorted(pts):
        # two pairs can share the same N90 (same checkpoint): put the second label below-right
        dy = -9 if m in seen else 2
        seen.add(m)
        a2.annotate(f"({a},{b})", (t, m), xytext=(4, dy), textcoords="offset points", fontsize=7)
    a2.set_xscale("log")
    a2.set_yscale("log")
    a2.set_xlim(lim)
    a2.set_ylim(lim)
    a2.set_xlabel("Mangard estimate from ρ measured on file 0")
    a2.set_ylabel("N90 measured on files 1-4")
    a2.set_title("Per pair: measured against theory", fontsize=10)
    a2.legend(loc="upper left", frameon=False, fontsize=8.5)
    fig.tight_layout()
    fig.savefig(fig_dir / "m4_attack_real_traces.png", dpi=150)
    plt.close(fig)


# --------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--experiments", type=int, default=N_EXPERIMENTS)
    parser.add_argument("--selection-only", action="store_true",
                        help="run step 1 on file 0 and redraw its two figures, then stop")
    args = parser.parse_args()

    fetch_data()
    fig_dir, res_dir = ROOT / "figures", ROOT / "results"
    fig_dir.mkdir(exist_ok=True)
    res_dir.mkdir(exist_ok=True)

    # ---- 1. selection, file 0 only ----
    sel = reassure.load_file(DATA_DIR / SELECTION_FILE)
    print(f"selection file: {len(sel)} traces, key {sel.key.hex()}, all ciphertexts verified")
    print("single-byte models:")
    single = single_byte_selection(sel)
    best = max(single, key=lambda k: (single[k]["bytes_ranked_first"], single[k]["mean_peak_rho"]))
    thr = 5.0 / math.sqrt(len(sel))
    hot = np.flatnonzero((np.abs(single[best]["curves"]) > thr).any(axis=0))
    single_window = (max(0, int(hot.min()) - SINGLE_BYTE_MARGIN),
                     min(sel.traces.shape[1], int(hot.max()) + SINGLE_BYTE_MARGIN + 1))

    print("two-byte map (120 pairs) ...", flush=True)
    ts = standardized(sel.traces)
    strength, peak, pair_curves = pair_map(sel, ts)
    pairs = pairwise.select_disjoint_pairs(strength)
    windows = [(int(peak[a, b]) - PAIR_HALF_WINDOW, int(peak[a, b]) + PAIR_HALF_WINDOW + 1)
               for a, b in pairs]
    n_theory = [traces_theory(strength[a, b]) for a, b in pairs]
    for (a, b), w, nt in zip(pairs, windows, n_theory):
        print(f"  pair ({a:2d},{b:2d}): |rho| {strength[a, b]:.3f}, window {w[0]}..{w[1] - 1}, "
              f"Mangard {nt:.0f} traces")
    plot_location(sel, single, best, pairs, windows, pair_curves, fig_dir)
    plot_pair_map(strength, pairs, fig_dir)
    if args.selection_only:
        return 0

    # ---- 2. attack, files 1-4, everything frozen ----
    attack_files = [DATA_DIR / n for n in FILES if n != SELECTION_FILE]
    att = reassure.load_files(attack_files)
    print(f"attack set: {len(att)} traces from {len(attack_files)} files")

    # 2a. baseline: best single-byte model, all 80 000 traces, its own window
    model = single[best]["model"]
    inputs = att.plaintexts if model.round_key == 0 else att.ciphertexts
    t = att.traces[:, single_window[0]:single_window[1]].astype(np.float64)
    guesses = []
    for j in range(16):
        acc = cpa.CpaAccumulator(t.shape[1])
        acc.update(model(inputs, j), t)
        guesses.append(int(np.abs(acc.correlation()).max(axis=1).argmax()))
    target = aes_ref.expand_key(list(att.key))[model.round_key]
    baseline_correct = int(sum(g == k for g, k in zip(guesses, target)))
    print(f"baseline single-byte attack, {len(att)} traces: {baseline_correct}/16 bytes right")

    # 2b. two-byte attack, repeated experiments
    cps = np.unique(np.geomspace(20, N_MAX, N_CHECKPOINTS).astype(int))
    # the 100 experiments take about an hour: cache the ranks, keyed by everything they depend on
    cache = ROOT / "build" / "m4" / "pair_ranks.npz"
    tag = repr((args.experiments, EXPERIMENT_SEED, pairs, windows, cps.tolist()))
    start = time.perf_counter()
    if cache.exists() and str(np.load(cache)["tag"]) == tag:
        cached = np.load(cache)
        ranks, elapsed = cached["ranks"], float(cached["seconds"])
        print(f"pair ranks read from {cache.relative_to(ROOT)}")
    else:
        ranks = pairwise.run_pair_experiments(att.traces, att.plaintexts, pairs, windows, att.key,
                                              args.experiments, cps, seed=EXPERIMENT_SEED)
        elapsed = time.perf_counter() - start
        cache.parent.mkdir(parents=True, exist_ok=True)
        np.savez(cache, ranks=ranks, seconds=elapsed, tag=tag)
    full = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=False, seed=1)
    per_pair = metrics.bootstrap_n_success(ranks, cps, 0.9, per_byte=True, seed=2)
    n_measured = [metrics.first_n_reaching(cps, np.mean(ranks[:, :, i] == 0, axis=0), 0.9)
                  for i in range(len(pairs))]
    plot_attack(cps, ranks, pairs, n_theory, n_measured, fig_dir, args.experiments)

    # 2c. one plain attack as an attacker would run it: first N_MAX traces, recover the key
    ref = att.traces.mean(axis=0, dtype=np.float64)
    recovered = bytearray(16)
    for (a, b), (w0, w1) in zip(pairs, windows):
        acc = pairwise.PairCpaAccumulator(w1 - w0)
        acc.update(pairwise.pair_hypotheses(att.plaintexts[:N_MAX], a, b),
                   att.traces[:N_MAX, w0:w1].astype(np.float64) - ref[w0:w1])
        best_guess = int(acc.scores().argmax())
        recovered[a], recovered[b] = best_guess // 256, best_guess % 256
    recovered = bytes(recovered)

    ratios = [m / t for m, t in zip(n_measured, n_theory) if m is not None]
    summary = {
        "dataset": "REASSURE AES-128 32bit FPGA, doi:10.5281/zenodo.2541682, CC BY 4.0",
        "key_in_files": sel.key.hex(),
        "selection_file0": {
            "single_byte_models": {k: {"bytes_ranked_first": v["bytes_ranked_first"],
                                       "ranks": v["ranks"], "mean_peak_rho": round(v["mean_peak_rho"], 4)}
                                   for k, v in single.items()},
            "best_single_byte_model": best,
            "single_byte_window": [single_window[0], single_window[1] - 1],
            "pairs": [list(p) for p in pairs],
            "pair_rho": [round(float(strength[a, b]), 3) for a, b in pairs],
            "pair_windows": [[w0, w1 - 1] for w0, w1 in windows],
            "pair_mangard_traces": [round(x) for x in n_theory],
        },
        "attack_files_1_to_4": {
            "traces": len(att),
            "baseline_single_byte_all_traces_bytes_right": baseline_correct,
            "pair_attack": {
                "experiments": args.experiments, "traces_per_experiment": N_MAX,
                "n90_full_key": full.value, "n90_full_key_ci95": [full.ci_low, full.ci_high],
                "n90_per_pair": per_pair.value, "n90_per_pair_ci95": [per_pair.ci_low, per_pair.ci_high],
                "final_success_rate_full_key": float(metrics.success_rate_full_key(ranks)[-1]),
                "n90_each_pair": n_measured,
                "ratio_measured_over_mangard": {
                    "median": round(float(np.median(ratios)), 2) if ratios else None,
                    "min": round(float(np.min(ratios)), 2) if ratios else None,
                    "max": round(float(np.max(ratios)), 2) if ratios else None},
                "seconds": round(elapsed, 1),
            },
            "plain_attack_first_traces": N_MAX,
            "plain_attack_recovered_key": recovered.hex(),
            "plain_attack_key_correct": recovered == att.key,
        },
        "note": ("experiments draw from the attack traces without replacement inside one "
                 f"experiment; with {N_MAX} traces each out of {len(att)}, two experiments share "
                 f"{100 * N_MAX / len(att):.1f} % of their traces on average"),
    }
    (res_dir / "m4_real_traces.json").write_text(json.dumps(summary, indent=2) + "\n",
                                                 encoding="utf-8")
    print(json.dumps(summary["attack_files_1_to_4"], indent=2))
    return 0 if recovered == att.key else 1


if __name__ == "__main__":
    sys.exit(main())
