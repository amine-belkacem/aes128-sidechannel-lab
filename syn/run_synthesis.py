"""Compile a core with several fitter seeds and collect area and Fmax.

    python syn/run_synthesis.py                       # aes128_core, seeds 1..5
    python syn/run_synthesis.py --top aes128_core --seeds 1 2 3
    python syn/run_synthesis.py --top aes128_core_v1 --generic MAX_DUMMY=15

Why several seeds: the fitter result (and above all Fmax) depends on the
placement seed. One run gives a single lucky or unlucky number; five runs
give a mean and a spread, which is what I report.

Quartus is found through QUARTUS_ROOTDIR, else at the default Windows
install path of Quartus Prime Lite 25.1. Results go to
results/synthesis_<top>[_<generics>].csv. Every core uses the same 10 ns
constraint, syn/aes128_core.sdc.
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import statistics
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYN = ROOT / "syn"
DEFAULT_QUARTUS = Path(r"C:\altera_lite\25.1std\quartus")
STA_CORNER = "Slow 1200mV 85C Model Fmax Summary"   # worst-case corner


@dataclass
class SeedResult:
    top: str
    seed: int
    logic_elements: int
    registers: int
    memory_bits: int
    fmax_mhz: float
    restricted_fmax_mhz: float


def quartus_sh() -> Path:
    root = Path(os.environ.get("QUARTUS_ROOTDIR", DEFAULT_QUARTUS))
    exe = root / "bin64" / ("quartus_sh.exe" if os.name == "nt" else "quartus_sh")
    if not exe.exists():
        sys.exit(f"quartus_sh not found at {exe}; set QUARTUS_ROOTDIR")
    return exe


def _int(text: str) -> int:
    return int(text.replace(",", ""))


def parse_fit_summary(path: Path) -> tuple[int, int, int]:
    text = path.read_text(encoding="utf-8", errors="replace")
    patterns = {
        "le": r"Total logic elements\s*:\s*([\d,]+)",
        "reg": r"Total registers\s*:\s*([\d,]+)",
        "mem": r"Total memory bits\s*:\s*([\d,]+)",
    }
    values = {}
    for name, pattern in patterns.items():
        match = re.search(pattern, text)
        if not match:
            raise ValueError(f"'{pattern}' not found in {path}")
        values[name] = _int(match.group(1))
    return values["le"], values["reg"], values["mem"]


def parse_fmax(path: Path, clock: str = "clk") -> tuple[float, float]:
    """Return (Fmax, restricted Fmax) in MHz for `clock` at the slow 85 C corner."""
    text = path.read_text(encoding="utf-8", errors="replace")
    # "; <title>" is the table itself; the bare title also appears in the
    # report's table of contents, which has no numbers in it
    start = text.find("; " + STA_CORNER)
    if start < 0:
        raise ValueError(f"section '{STA_CORNER}' not found in {path}")
    section = text[start:start + 2000]
    row = re.search(r";\s*([\d.]+)\s*MHz\s*;\s*([\d.]+)\s*MHz\s*;\s*" + re.escape(clock) + r"\s*;",
                    section)
    if not row:
        raise ValueError(f"no Fmax row for clock '{clock}' in {path}")
    return float(row.group(1)), float(row.group(2))


def run_tag(top: str, generics: list[str]) -> str:
    """aes128_core_v1 + ["MAX_DUMMY=15"] -> "aes128_core_v1_MAX_DUMMY15"."""
    return "_".join([top] + [g.replace("=", "") for g in generics])


def compile_seed(top: str, seed: int, generics: list[str] | None = None) -> SeedResult:
    generics = generics or []
    work = SYN / "work" / f"{run_tag(top, generics)}_seed{seed}"
    work.mkdir(parents=True, exist_ok=True)
    cmd = [str(quartus_sh()), "-t", str(SYN / "compile_core.tcl"), top, str(seed),
           str(ROOT / "rtl"), str(SYN / "aes128_core.sdc"), *generics]
    log = work / "quartus.log"
    with log.open("w", encoding="utf-8") as out:
        code = subprocess.run(cmd, cwd=work, stdout=out, stderr=subprocess.STDOUT).returncode
    if code != 0:
        sys.exit(f"Quartus failed for seed {seed}, see {log}")
    reports = work   # no PROJECT_OUTPUT_DIRECTORY set: reports sit next to the .qpf
    le, reg, mem = parse_fit_summary(reports / f"{top}.fit.summary")
    fmax, restricted = parse_fmax(reports / f"{top}.sta.rpt")
    return SeedResult(top, seed, le, reg, mem, fmax, restricted)


def summarize(results: list[SeedResult]) -> str:
    def stats(values):
        mean = statistics.mean(values)
        spread = statistics.stdev(values) if len(values) > 1 else 0.0
        return f"{mean:.1f} +/- {spread:.1f} (min {min(values):.1f}, max {max(values):.1f})"

    lines = [f"{len(results)} seeds: {[r.seed for r in results]}",
             "logic elements : " + stats([r.logic_elements for r in results]),
             "registers      : " + stats([r.registers for r in results]),
             "memory bits    : " + stats([r.memory_bits for r in results]),
             "Fmax (MHz)     : " + stats([r.fmax_mhz for r in results]),
             "restricted Fmax: " + stats([r.restricted_fmax_mhz for r in results])]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--top", default="aes128_core")
    parser.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    parser.add_argument("--generic", action="append", default=[], metavar="NAME=VALUE",
                        help="top-level generic, can be repeated")
    args = parser.parse_args()
    tag = run_tag(args.top, args.generic)

    results = []
    for seed in args.seeds:
        print(f"compiling {tag}, seed {seed} ...", flush=True)
        result = compile_seed(args.top, seed, args.generic)
        print(f"  {result}", flush=True)
        results.append(result)

    out_dir = ROOT / "results"
    out_dir.mkdir(exist_ok=True)
    csv_path = out_dir / f"synthesis_{tag}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(results[0])))
        writer.writeheader()
        writer.writerows(asdict(r) for r in results)

    summary = summarize(results)
    (out_dir / f"synthesis_{tag}_summary.txt").write_text(
        f"device EP4CE115F29C7, Quartus Prime Lite, corner {STA_CORNER}\n{summary}\n",
        encoding="utf-8")
    print(summary)
    print(f"written: {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
