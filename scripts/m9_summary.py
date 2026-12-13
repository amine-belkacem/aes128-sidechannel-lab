"""Milestone 9: one overview figure and one table for the four cores.

Reads only the result files of the earlier milestones (results/*.json and
the synthesis CSVs), nothing is recomputed:

    python scripts/m9_summary.py

Writes figures/m9_overview.png and results/m9_summary.json.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

TEAL, VIOLET, MAGENTA, YELLOW, GREEN = "#1baf7a", "#6250d6", "#e87ba4", "#eda100", "#008300"
GREY = "#8a8986"
TVLA_THRESHOLD = 4.5


def load(name: str) -> dict:
    return json.loads((ROOT / "results" / name).read_text(encoding="utf-8"))


def collect() -> dict:
    m3, m5 = load("m3_attack_metrics.json"), load("m5_dummy_rounds.json")
    m7, m8 = load("m7_masking.json"), load("m8_dom.json")
    att = m8["second_order_attack"]["runs"]
    v1 = m5["attacks"]["15"]
    key_traces = [
        # label, traces, kind, note
        ("V0, CPA", m3["levels"]["0"]["n90_full_key"], "N90", "M3"),
        ("V1 (D = 15), CPA on the integrated rounds",
         v1["attacks"]["round10_sum"]["n90_full_key"], "N90", "M5"),
        ("V1 (D = 15), profiled realignment, then CPA",
         v1["alignment"]["profiled"]["n90_full_key"], "N90", "M5"),
        ("V2, first-order CPA", None, "not found",
         f"0/16 bytes with {m7['register_model']['V2, masks on']['cpa_traces']:,} traces (M7)"),
        ("V2, second-order CPA", att["V2, masks on, order 2, sigma 0"]["all_16_from"], "one run",
         "M8"),
        ("V3, first-order CPA", None, "not found",
         f"0/16 bytes with {m8['second_order_attack']['blocks']:,} traces (M8)"),
        ("V3, second-order CPA", att["V3, masks on, order 2, sigma 0"]["all_16_from"], "one run",
         "M8"),
    ]
    reg7, reg8 = m7["register_model"], m8["register_model"]
    sb7, sb8 = m7["gate_level_sbox"], m8["gate_level_sbox"]
    key = "LUTs, all toggles, 1 ns bins"
    tvla = {
        "V2 (Trichina)": {
            "register model, masks on": reg7["V2, masks on"]["tvla_order1_max"],
            "register model, masks off": reg7["V2, masks forced to 0"]["tvla_order1_max"],
            "gate level, one S-box, masks on": sb7["tvla"][key]["order1"]["max_abs_t"],
            "gate level, one S-box, masks off": sb7["control_masks_off"]["tvla"][key]["order1"]["max_abs_t"],
        },
        "V3 (DOM)": {
            "register model, masks on": reg8["V3, masks on"]["tvla_order1_max"],
            "register model, masks off": reg8["V3, masks forced to 0"]["tvla_order1_max"],
            "gate level, one S-box, masks on": sb8["tvla"][key]["order1"]["max_abs_t"],
            "gate level, one S-box, masks off": sb8["control_masks_off"]["tvla"][key]["order1"]["max_abs_t"],
        },
    }
    return {"traces_for_full_key": [dict(zip(("attack", "traces", "kind", "source"), r))
                                    for r in key_traces],
            "first_order_tvla_max_abs_t": tvla,
            "gate_level_traces": {"V2 (Trichina)": sb7["setup"]["traces"],
                                  "V3 (DOM)": sb8["setup"]["traces"]},
            "register_blocks": {"V2 (Trichina)": reg7["blocks"], "V3 (DOM)": reg8["blocks"]},
            "cost": m8["cost"]}


def plot(s: dict, path: Path) -> None:
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(13, 4.6),
                                 gridspec_kw={"width_ratios": [1.35, 1]})
    # left: traces for the full key
    rows = s["traces_for_full_key"]
    limit = max(r["traces"] or 0 for r in rows) * 6
    for i, r in enumerate(rows):
        color = {"V0": GREY, "V1": YELLOW, "V2": VIOLET, "V3": TEAL}[r["attack"][:2]]
        if r["traces"] is None:
            a1.barh(i, limit, color="white", edgecolor=color, hatch="//", height=0.6)
            a1.text(limit * 0.9, i, "not found: " + r["source"], va="center", ha="right", fontsize=8,
                    bbox={"facecolor": "white", "edgecolor": "none", "pad": 1})
        else:
            a1.barh(i, r["traces"], color=color, height=0.6)
            tag = "N90" if r["kind"] == "N90" else "one run"
            a1.text(r["traces"] * 1.15, i, f"{r['traces']:,} ({tag}, {r['source']})",
                    va="center", fontsize=8)
    a1.set_yticks(range(len(rows)), [r["attack"] for r in rows], fontsize=8.5)
    a1.invert_yaxis()
    a1.set_xscale("log")
    a1.set_xlim(100, limit * 4)
    a1.set_xlabel("traces to recover the full 128-bit key (log)")
    a1.set_title("Register model, no added noise: what each attacker needs", fontsize=10)

    # right: first-order TVLA, register model against gate level
    groups = list(s["first_order_tvla_max_abs_t"])
    labels = ["register model, masks on", "gate level, one S-box, masks on",
              "register model, masks off", "gate level, one S-box, masks off"]
    colors = [TEAL, MAGENTA, GREY, "#c9c8c5"]
    w = 0.2
    for k, (lab, col) in enumerate(zip(labels, colors)):
        for g, grp in enumerate(groups):
            v = s["first_order_tvla_max_abs_t"][grp][lab]
            x = g + (k - 1.5) * w
            a2.bar(x, v, width=w * 0.92, color=col, label=lab if g == 0 else None)
            a2.text(x, v * 1.12, f"{v:,.0f}" if v >= 100 else f"{v:.3g}", ha="center", fontsize=7.5)
    a2.axhline(TVLA_THRESHOLD, color=MAGENTA, lw=1, ls="--")
    a2.text(0.5, TVLA_THRESHOLD * 1.2, "|t| = 4.5", color=MAGENTA, fontsize=7.5, ha="center")
    a2.set_yscale("log")
    a2.set_ylim(0.5, 1e5)
    a2.set_xticks(range(len(groups)), groups)
    a2.set_ylabel("max |t|, first order")
    a2.set_title("First-order TVLA: the glitches break V2, not V3", fontsize=10)
    a2.legend(frameon=False, fontsize=7.5, loc="upper left", ncol=1)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main() -> int:
    s = collect()
    plot(s, ROOT / "figures" / "m9_overview.png")
    out = ROOT / "results" / "m9_summary.json"
    out.write_text(json.dumps(s, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(s["traces_for_full_key"], indent=1))
    print(f"written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
