"""Compile and run every self-checking VHDL testbench with GHDL.

Same script locally (Windows) and in CI (Linux). GHDL is taken from the
GHDL environment variable, else from PATH.

    python scripts/run_hdl_tests.py                 # all testbenches
    python scripts/run_hdl_tests.py --count 200     # fewer random blocks
    python scripts/run_hdl_tests.py --inject-fault  # must report a failure

With --inject-fault, tb_aes_kat runs with one expected bit flipped and
tb_aes_v1_random, tb_aes_v2_random and tb_aes_v3_random expect one cycle
less. The script exits 0 only if all four runs FAIL, which proves the checkers work.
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
    "rtl/aes128_core_v1.vhd",
    "rtl/aes_masked_pkg.vhd",
    "rtl/trichina_gf16.vhd",
    "rtl/masked_sbox.vhd",
    "rtl/aes128_core_v2.vhd",
    "rtl/dom_sbox.vhd",
    "rtl/aes128_core_v3.vhd",
    "tb/tb_aes_util_pkg.vhd",
    "tb/tb_aes_pkg.vhd",
    "tb/tb_aes_kat.vhd",
    "tb/tb_aes_random.vhd",
    "tb/tb_trace_dump.vhd",
    "tb/tb_aes_v1_random.vhd",
    "tb/tb_trace_dump_v1.vhd",
    "tb/tb_aes_v2_random.vhd",
    "tb/tb_trace_dump_v2.vhd",
    "tb/tb_aes_v3_random.vhd",
    "tb/tb_trace_dump_v3.vhd",
]
V1_DUMMY_VALUES = (0, 3, 15)      # D values tested for the V1 core
V1_DUMP_CHECK_DUMMY = 3
DUMP_CHECK_TRACES = 200   # register dump compared to the Python model in CI
DUMP_CHECK_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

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


def record_register_dump(ghdl: str, key: bytes, plaintexts, out_dir: Path) -> Path:
    """Run tb_trace_dump on `plaintexts` and return the path of the dump file.

    The sources must already be analyzed (see analyze()).
    """
    sys.path.insert(0, str(ROOT))
    from sca.leakage import write_trace_inputs

    out_dir.mkdir(parents=True, exist_ok=True)
    inputs = out_dir / "trace_inputs.txt"
    dump = out_dir / "trace_dump.txt"
    write_trace_inputs(inputs, key, plaintexts)
    code, seconds = elab_run(ghdl, "tb_trace_dump",
                             {"INPUT_FILE": str(inputs), "DUMP_FILE": str(dump)})
    if code != 0:
        sys.exit("tb_trace_dump failed")
    print(f"--> tb_trace_dump: {len(plaintexts)} encryptions in {seconds:.1f} s", flush=True)
    return dump


def check_register_dump(ghdl: str) -> bool:
    """Every value the hardware register held must match the Python model."""
    import numpy as np
    sys.path.insert(0, str(ROOT))
    from sca.leakage import read_register_dump, verify_against_model

    rng = np.random.default_rng(2026)
    pts = rng.integers(0, 256, size=(DUMP_CHECK_TRACES, 16), dtype=np.uint8)
    dump_path = record_register_dump(ghdl, DUMP_CHECK_KEY, pts, BUILD / "dump_check")
    try:
        dump = read_register_dump(dump_path)
        verify_against_model(dump, DUMP_CHECK_KEY)
    except (AssertionError, ValueError) as err:
        print(f"--> register dump check: FAIL\n{err}")
        return False
    print(f"--> register dump check: PASS ({DUMP_CHECK_TRACES} encryptions x 12 register "
          f"values match the Python model)\n", flush=True)
    return True


def record_dump_v1(ghdl: str, key: bytes, plaintexts, rnd, delays, max_dummy: int,
                   out_dir: Path) -> Path:
    """Run tb_trace_dump_v1 and return the path of the dump file."""
    sys.path.insert(0, str(ROOT))
    from sca.dummy_rounds import write_inputs

    out_dir.mkdir(parents=True, exist_ok=True)
    inputs, dump = out_dir / "trace_inputs_v1.txt", out_dir / "trace_dump_v1.txt"
    write_inputs(inputs, key, plaintexts, rnd, delays)
    code, seconds = elab_run(ghdl, "tb_trace_dump_v1",
                             {"INPUT_FILE": str(inputs), "DUMP_FILE": str(dump),
                              "MAX_DUMMY": str(max_dummy)})
    if code != 0:
        sys.exit("tb_trace_dump_v1 failed")
    print(f"--> tb_trace_dump_v1 (D = {max_dummy}): {len(plaintexts)} encryptions "
          f"in {seconds:.1f} s", flush=True)
    return dump


def check_dump_v1(ghdl: str) -> bool:
    """Every flip of the five V1 registers must match the Python model."""
    import numpy as np
    sys.path.insert(0, str(ROOT))
    from sca.dummy_rounds import read_dump, verify_dump

    rng = np.random.default_rng(2027)
    n, d = DUMP_CHECK_TRACES, V1_DUMP_CHECK_DUMMY
    pts = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 256, size=(n, 32), dtype=np.uint8)
    delays = rng.integers(0, 256, size=n, dtype=np.uint8)
    path = record_dump_v1(ghdl, DUMP_CHECK_KEY, pts, rnd, delays, d, BUILD / "dump_check_v1")
    try:
        verify_dump(read_dump(path, d), DUMP_CHECK_KEY, rnd, delays, d)
    except (AssertionError, ValueError) as err:
        print(f"--> V1 register dump check: FAIL\n{err}")
        return False
    print(f"--> V1 register dump check: PASS ({n} encryptions x {d + 12} edges x 5 registers "
          f"match the Python model)\n", flush=True)
    return True


def record_dump_v2(ghdl: str, key: bytes, plaintexts, masks, rnd_rounds,
                   out_dir: Path) -> Path:
    """Run tb_trace_dump_v2 and return the path of the dump file."""
    sys.path.insert(0, str(ROOT))
    from sca.masking import write_inputs

    out_dir.mkdir(parents=True, exist_ok=True)
    inputs, dump = out_dir / "trace_inputs_v2.txt", out_dir / "trace_dump_v2.txt"
    write_inputs(inputs, key, plaintexts, masks, rnd_rounds)
    code, seconds = elab_run(ghdl, "tb_trace_dump_v2",
                             {"INPUT_FILE": str(inputs), "DUMP_FILE": str(dump)})
    if code != 0:
        sys.exit("tb_trace_dump_v2 failed")
    print(f"--> tb_trace_dump_v2: {len(plaintexts)} encryptions in {seconds:.1f} s", flush=True)
    return dump


def check_dump_v2(ghdl: str) -> bool:
    """Both share registers of V2, after every edge, must match the Python model."""
    import numpy as np
    sys.path.insert(0, str(ROOT))
    from sca.masking import read_dump, verify_dump

    rng = np.random.default_rng(2028)
    n = DUMP_CHECK_TRACES
    pts = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    masks = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 256, size=(n, 10, 48), dtype=np.uint8)
    path = record_dump_v2(ghdl, DUMP_CHECK_KEY, pts, masks, rnd, BUILD / "dump_check_v2")
    try:
        verify_dump(read_dump(path), DUMP_CHECK_KEY, masks, rnd)
    except (AssertionError, ValueError) as err:
        print(f"--> V2 register dump check: FAIL\n{err}")
        return False
    print(f"--> V2 register dump check: PASS ({n} encryptions x 11 edges x 2 share registers "
          f"match the Python model)\n", flush=True)
    return True


DUMP_CHECK_V3 = 100       # V3 dumps 61 edges x 2176 flip-flops per block


def check_dump_v3(ghdl: str) -> bool:
    """Every data flip-flop of V3 (state shares and the five S-box banks),
    after every edge, must match the Python model."""
    import numpy as np
    sys.path.insert(0, str(ROOT))
    from sca import dom

    rng = np.random.default_rng(2029)
    n = DUMP_CHECK_V3
    pts = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    masks = rng.integers(0, 256, size=(n, 16), dtype=np.uint8)
    rnd = rng.integers(0, 16, size=(n, 10, 16, dom.NIBBLES_PER_SBOX), dtype=np.uint8)
    out_dir = BUILD / "dump_check_v3"
    out_dir.mkdir(parents=True, exist_ok=True)
    inputs, dump = out_dir / "trace_inputs_v3.txt", out_dir / "trace_dump_v3.txt"
    dom.write_inputs(inputs, DUMP_CHECK_KEY, pts, masks, rnd)
    code, seconds = elab_run(ghdl, "tb_trace_dump_v3",
                             {"INPUT_FILE": str(inputs), "DUMP_FILE": str(dump)})
    if code != 0:
        print("--> tb_trace_dump_v3: FAIL (simulation)")
        return False
    print(f"--> tb_trace_dump_v3: {n} encryptions in {seconds:.1f} s", flush=True)
    try:
        dom.verify_dump(dom.read_dump(dump), DUMP_CHECK_KEY, masks, rnd)
    except (AssertionError, ValueError) as err:
        print(f"--> V3 register dump check: FAIL\n{err}")
        return False
    print(f"--> V3 register dump check: PASS ({n} encryptions x 61 edges x 2176 flip-flops "
          f"match the Python model)\n", flush=True)
    return True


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
        code_v1, _ = elab_run(ghdl, "tb_aes_v1_random",
                              {"VECTOR_FILE": "random_vectors.txt", "MAX_DUMMY": "3",
                               "INJECT_FAULT": "true"})
        if code_v1 == 0:
            print("PROBLEM: the injected V1 latency fault was NOT detected")
            return 1
        code_v2, _ = elab_run(ghdl, "tb_aes_v2_random",
                              {"VECTOR_FILE": "random_vectors.txt", "INJECT_FAULT": "true"})
        if code_v2 == 0:
            print("PROBLEM: the injected V2 latency fault was NOT detected")
            return 1
        code_v3, _ = elab_run(ghdl, "tb_aes_v3_random",
                              {"VECTOR_FILE": "random_vectors.txt", "INJECT_FAULT": "true"})
        if code_v3 == 0:
            print("PROBLEM: the injected V3 latency fault was NOT detected")
            return 1
        print("OK: the four injected faults were detected (non-zero exits, as expected)")
        return 0

    benches = [
        ("tb_aes_pkg", {"SBOX_FILE": "sbox.txt"}),
        ("tb_aes_kat", {}),
        ("tb_aes_random", {"VECTOR_FILE": "random_vectors.txt"}),
    ] + [("tb_aes_v1_random", {"VECTOR_FILE": "random_vectors.txt", "MAX_DUMMY": str(d)})
         for d in V1_DUMMY_VALUES] + [
        ("tb_aes_v2_random", {"VECTOR_FILE": "random_vectors.txt"}),
        ("tb_aes_v3_random", {"VECTOR_FILE": "random_vectors.txt"})]
    failures = []
    for top, generics in benches:
        code, seconds = elab_run(ghdl, top, generics)
        print(f"--> {top}: {'PASS' if code == 0 else 'FAIL'} ({seconds:.1f} s)\n", flush=True)
        if code != 0:
            failures.append(top)
    if not check_register_dump(ghdl):
        failures.append("tb_trace_dump")
    if not check_dump_v1(ghdl):
        failures.append("tb_trace_dump_v1")
    if not check_dump_v2(ghdl):
        failures.append("tb_trace_dump_v2")
    if not check_dump_v3(ghdl):
        failures.append("tb_trace_dump_v3")

    if failures:
        print("FAILED testbenches: " + ", ".join(failures))
        return 1
    print(f"all {len(benches) + 4} testbench runs passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
