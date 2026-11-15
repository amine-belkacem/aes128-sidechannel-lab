"""Gate-level timing simulation of a core: Quartus netlist + SDF in Questa.

    netlist = export_netlist("aes128_core")        # post-fit .vho + .sdo, cached
    result  = simulate(netlist, key, plaintexts, work_dir)

simulate() cuts the plaintexts into chunks of CHUNK blocks. Each chunk is
one Questa run (tb/tb_gate_traces.vhd) that dumps every net to a VCD file;
the VCD is counted right away by sca/glitch_traces.py and deleted (it is
about 1 MB per block). Each chunk result is cached, so an interrupted run
resumes where it stopped. Chunks can run in parallel, one Questa process
each, but the free Starter licence is node-locked to ONE session at a time,
so the default is one worker.

Why Questa and not GHDL: GHDL compiles the Intel VITAL cell models and the
SDF file (after renaming the extended identifiers it cannot annotate), but
it simulated fewer than 20 blocks in 13 minutes, where Questa needs about
4 s per block. Questa Altera Starter Edition comes with Quartus Lite.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sca import glitch_traces as gt  # noqa: E402

DEFAULT_QUARTUS = Path(r"C:\altera_lite\25.1std\quartus")
DEFAULT_QUESTA = Path(r"C:\altera_lite\25.1std\questa_fse\win64")
CHUNK = 100
SEED = 1                                  # fitter seed of the exported netlist
TB = ROOT / "tb" / "tb_gate_traces.vhd"


@dataclass
class Netlist:
    top: str
    vho: Path
    sdo: Path


def _exe(folder: Path, name: str) -> str:
    return str(folder / (name + (".exe" if os.name == "nt" else "")))


def questa_bin() -> Path:
    path = Path(os.environ.get("QUESTA_BIN", DEFAULT_QUESTA))
    if not Path(_exe(path, "vsim")).exists():
        sys.exit(f"vsim not found in {path}; set QUESTA_BIN")
    return path


def export_netlist(top: str, generics: list[str] | None = None) -> Netlist:
    """Compile the core with Quartus and write its post-fit netlist and the
    slow-corner SDF (85 C). Cached in build/m6/netlist_<top>."""
    generics = generics or []
    tag = "_".join([top] + [g.replace("=", "") for g in generics])
    work = ROOT / "build" / "m6" / f"netlist_{tag}"
    vho = work / "simulation" / "questa" / f"{top}.vho"
    sdo = work / "simulation" / "questa" / f"{top}_vhd.sdo"
    sources = [ROOT / "rtl" / "aes_pkg.vhd", ROOT / "rtl" / f"{top}.vhd"]
    if vho.exists() and sdo.exists() and vho.stat().st_mtime > max(s.stat().st_mtime for s in sources):
        return Netlist(top, vho, sdo)
    work.mkdir(parents=True, exist_ok=True)
    quartus = Path(os.environ.get("QUARTUS_ROOTDIR", DEFAULT_QUARTUS)) / "bin64"
    cmd = [_exe(quartus, "quartus_sh"), "-t", str(ROOT / "syn" / "export_netlist.tcl"), top,
           str(SEED), str(ROOT / "rtl"), str(ROOT / "syn" / "aes128_core.sdc"), *generics]
    print(f"Quartus: compiling {tag} and writing its netlist ...", flush=True)
    with (work / "quartus.log").open("w", encoding="utf-8") as log:
        if subprocess.run(cmd, cwd=work, stdout=log, stderr=subprocess.STDOUT).returncode:
            sys.exit(f"Quartus failed, see {work / 'quartus.log'}")
    return Netlist(top, vho, sdo)


def compile_library(netlist: Netlist, lib_dir: Path) -> Path:
    """Compile the netlist and the bench once, in VHDL-93 like the cell models."""
    q = questa_bin()
    lib_dir.mkdir(parents=True, exist_ok=True)
    stamp = lib_dir / "compiled.stamp"
    newest = max(netlist.vho.stat().st_mtime, TB.stat().st_mtime)
    if stamp.exists() and stamp.stat().st_mtime > newest:
        return lib_dir
    shutil.rmtree(lib_dir / "gate", ignore_errors=True)
    for cmd in ([_exe(q, "vlib"), "gate"],
                [_exe(q, "vcom"), "-quiet", "-93", "-work", "gate", str(netlist.vho)],
                [_exe(q, "vcom"), "-quiet", "-93", "-work", "gate", str(TB)]):
        r = subprocess.run(cmd, cwd=lib_dir, capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"{' '.join(cmd)} failed:\n{r.stdout}\n{r.stderr}")
    stamp.write_text("ok\n")
    return lib_dir


def _local_sdf(netlist: Netlist, lib_dir: Path) -> str:
    """Questa splits -sdftyp at spaces, even inside braces or quotes, and
    this project lives under a path with spaces: copy the SDF next to the
    library and name it relative to the chunk folder (work/chunks/chunkNNNN)."""
    local = lib_dir / netlist.sdo.name
    if not local.exists() or local.stat().st_mtime < netlist.sdo.stat().st_mtime:
        shutil.copy2(netlist.sdo, local)
    return f"../../{lib_dir.name}/{netlist.sdo.name}"


def _write_inputs(path: Path, key: bytes, plaintexts: np.ndarray) -> None:
    with path.open("w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
        for p in plaintexts:
            f.write(bytes(p).hex() + "\n")


def run_chunk(args) -> Path:
    """One Questa run on one chunk; returns the cached .npz of its counts."""
    netlist, lib_dir, key, plaintexts, out, reg_nets = args
    if out.exists():
        with np.load(out) as old:
            if np.array_equal(old["plaintexts"], plaintexts) and bytes(old["key"]) == key:
                return out
        out.unlink()                         # stale chunk from other inputs
    q = questa_bin()
    d = out.with_suffix("")
    d.mkdir(parents=True, exist_ok=True)
    _write_inputs(d / "in.txt", key, plaintexts)
    do = d / "run.do"
    gate_lib = (lib_dir / "gate").as_posix()
    do.write_text(
        f"vmap gate {{{gate_lib}}}\n"
        f"vsim -quiet -t 1ps -lib gate -sdftyp /tb_gate_traces/dut={_local_sdf(netlist, lib_dir)} "
        f"-gINPUT_FILE=in.txt -gCT_FILE=ct.txt +no_glitch_msg tb_gate_traces\n"
        "vcd file gate.vcd\n"
        "vcd add /tb_gate_traces/dut/*\n"
        "run -all\nquit -f\n", encoding="ascii")
    start = time.perf_counter()
    r = subprocess.run([_exe(q, "vsim"), "-c", "-do", "run.do"], cwd=d,
                       capture_output=True, text=True)
    seconds = time.perf_counter() - start
    if r.returncode or "Errors: 0" not in r.stdout:
        raise RuntimeError(f"Questa failed in {d}:\n{r.stdout[-3000:]}")
    counts, groups, settled = gt.count_vcd(d / "gate.vcd", len(plaintexts), reg_nets=reg_nets,
                                           groups={"state": "state_reg", "key": "key_reg"},
                                           settled=True)
    with (d / "ct.txt").open(encoding="ascii") as f:
        cts = np.array([list(bytes.fromhex(line.strip())) for line in f], dtype=np.uint8)
    if cts.shape != (len(plaintexts), 16):
        raise RuntimeError(f"{d}: {len(cts)} ciphertexts for {len(plaintexts)} blocks")
    np.savez_compressed(out, counts=counts, settled=settled, state=groups["state"],
                        keyreg=groups["key"], ciphertexts=cts, sim_seconds=seconds,
                        plaintexts=plaintexts, key=np.frombuffer(key, dtype=np.uint8))
    shutil.rmtree(d)                       # the VCD is about 1 MB per block
    return out


def simulate(netlist: Netlist, key: bytes, plaintexts: np.ndarray, work: Path,
             workers: int = 1) -> dict:
    """Counts for every block, from cached chunks when they exist."""
    lib_dir = compile_library(netlist, work / "lib")
    reg_nets = gt.register_nets(netlist.vho)
    jobs = []
    for i, start in enumerate(range(0, len(plaintexts), CHUNK)):
        jobs.append((netlist, lib_dir, key, plaintexts[start:start + CHUNK],
                     work / "chunks" / f"chunk{i:04d}.npz", reg_nets))
    (work / "chunks").mkdir(parents=True, exist_ok=True)
    todo = sum(not j[4].exists() for j in jobs)
    print(f"gate-level simulation: {len(jobs)} chunks of {CHUNK}, {todo} to run, "
          f"{workers} in parallel", flush=True)
    t0 = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for n, path in enumerate(pool.map(run_chunk, jobs), start=1):
            if n % 5 == 0 or n == len(jobs):
                print(f"  {n}/{len(jobs)} chunks ({time.perf_counter() - t0:.0f} s)", flush=True)
    parts = [np.load(j[4]) for j in jobs]
    out = {k: np.concatenate([p[k] for p in parts]) for k in
           ("counts", "settled", "state", "ciphertexts")}
    out["key"] = np.concatenate([p["keyreg"] for p in parts])
    return out | {
        "sim_seconds_total": float(sum(float(p["sim_seconds"]) for p in parts))}
