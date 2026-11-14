"""Compile and run every self-checking VHDL testbench with GHDL.

Same script locally (Windows) and in CI (Linux). GHDL is taken from the
GHDL environment variable, else from PATH.

    python scripts/run_hdl_tests.py                 # all testbenches
    python scripts/run_hdl_tests.py --count 200     # fewer random blocks
    python scripts/run_hdl_tests.py --inject-fault  # must report a failure

With --inject-fault, tb_aes_kat runs with one expected bit flipped. The
script exits 0 only if that run FAILS, which proves the checker works.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build" / "ghdl"

# analysis order matters: packages before the units that use them
SOURCES = [
    "rtl/aes_pkg.vhd",
    "rtl/aes128_core.vhd",
    "tb/tb_aes_util_pkg.vhd",
    "tb/tb_aes_pkg.vhd",
    "tb/tb_aes_kat.vhd",
    "tb/tb_aes_random.vhd",
]

GHDL_FLAGS = ["--std=08", "-frelaxed", f"--workdir={BUILD}"]


def find_ghdl() -> str:
    candidate = os.environ.get("GHDL") or shutil.which("ghdl")
    if not candidate:
        sys.exit("GHDL not found: put it on PATH or set the GHDL environment variable")
    return candidate


def run(cmd: list[str], cwd: Path) -> int:
    print("$ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd).returncode


def analyze(ghdl: str) -> None:
    BUILD.mkdir(parents=True, exist_ok=True)
    for src in SOURCES:
        if run([ghdl, "-a", *GHDL_FLAGS, str(ROOT / src)], ROOT) != 0:
            sys.exit(f"analysis failed: {src}")


def elab_run(ghdl: str, top: str, generics: dict[str, str]) -> tuple[int, float]:
    gen_args = [f"-g{name}={value}" for name, value in generics.items()]
    start = time.perf_counter()
    # disable-at-0: before reset the registers hold 'U', and numeric_std
    # warns about it at t = 0 only; later warnings stay enabled
    code = run([ghdl, "--elab-run", *GHDL_FLAGS, top, *gen_args,
                "--ieee-asserts=disable-at-0"], BUILD)
    return code, time.perf_counter() - start


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=10_000, help="random blocks")
    parser.add_argument("--inject-fault", action="store_true")
    args = parser.parse_args()

    ghdl = find_ghdl()
    gen = [sys.executable, str(ROOT / "scripts" / "gen_vectors.py"), str(BUILD),
           "--count", str(args.count)]
    if run(gen, ROOT) != 0:
        sys.exit("vector generation failed")
    analyze(ghdl)

    if args.inject_fault:
        code, _ = elab_run(ghdl, "tb_aes_kat", {"INJECT_FAULT": "true"})
        if code == 0:
            print("PROBLEM: the injected fault was NOT detected")
            return 1
        print("OK: the injected fault was detected (non-zero exit, as expected)")
        return 0

    benches = [
        ("tb_aes_pkg", {"SBOX_FILE": "sbox.txt"}),
        ("tb_aes_kat", {}),
        ("tb_aes_random", {"VECTOR_FILE": "random_vectors.txt"}),
    ]
    failures = []
    for top, generics in benches:
        code, seconds = elab_run(ghdl, top, generics)
        print(f"--> {top}: {'PASS' if code == 0 else 'FAIL'} ({seconds:.1f} s)\n", flush=True)
        if code != 0:
            failures.append(top)

    if failures:
        print("FAILED testbenches: " + ", ".join(failures))
        return 1
    print(f"all {len(benches)} testbenches passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
