"""Gate-level timing simulation of a core: Quartus netlist + SDF in Questa.

    netlist = export_netlist("aes128_core")        # post-fit .vho + .sdo, cached
    result  = simulate(netlist, key, plaintexts, work_dir)

simulate() cuts the plaintexts into chunks of CHUNK blocks. Each chunk is
one Questa run of a bench (tb/tb_gate_traces.vhd for V0,
tb/tb_gate_traces_v2.vhd for the masked core) that dumps every net to a VCD
file; the VCD is counted right away by sca/glitch_traces.py and deleted
(about 1 MB per block). Each chunk result is cached, so an interrupted run
resumes where it stopped. Chunks can run in parallel, one Questa process
each, but the free Starter licence is node-locked to ONE session at a time,
so the default is one worker.

Why Questa and not GHDL: GHDL compiles the Intel VITAL cell models and the
SDF file (after renaming the extended identifiers it cannot annotate), but
it simulated fewer than 20 blocks in 13 minutes, where Questa needs about
4 s per block. Questa Altera Starter Edition comes with Quartus Lite.
"""

from __future__ import annotations

import hashlib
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
RESET_CYCLES = 4                          # the benches release reset after 4 falling edges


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


def layout(period_ps: int, cycles_per_block: int = 12) -> gt.TraceLayout:
    """Time layout of the benches: the first load edge comes 5.5 periods
    after t = 0 (4 reset cycles, start set on the 5th falling edge)."""
    return gt.TraceLayout(period_ps=period_ps,
                          first_load_ps=(RESET_CYCLES + 1) * period_ps + period_ps // 2,
                          cycles_per_block=cycles_per_block)


def export_netlist(top: str, generics: list[str] | None = None) -> Netlist:
    """Compile the core with Quartus and write its post-fit netlist and the
    slow-corner SDF (85 C). Cached in build/m6/netlist_<top>."""
    generics = generics or []
    tag = "_".join([top] + [g.replace("=", "") for g in generics])
    work = ROOT / "build" / "m6" / f"netlist_{tag}"
    vho = work / "simulation" / "questa" / f"{top}.vho"
    sdo = work / "simulation" / "questa" / f"{top}_vhd.sdo"
    names = ["aes_pkg.vhd", f"{top}.vhd"]
    if top in ("aes128_core_v2", "masked_sbox_reg"):            # same rule as the Tcl script
        names += ["aes_masked_pkg.vhd", "trichina_gf16.vhd", "masked_sbox.vhd"]
    if top in ("aes128_core_v3", "dom_sbox_reg"):
        names += ["aes_masked_pkg.vhd", "dom_sbox.vhd"]
    sources = [ROOT / "rtl" / n for n in names]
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


def compile_library(netlist: Netlist, lib_dir: Path, bench: str = "tb_gate_traces") -> Path:
    """Compile the netlist and the bench once, in VHDL-93 like the cell models."""
    q = questa_bin()
    tb = ROOT / "tb" / f"{bench}.vhd"
    lib_dir.mkdir(parents=True, exist_ok=True)
    stamp = lib_dir / "compiled.stamp"
    newest = max(netlist.vho.stat().st_mtime, tb.stat().st_mtime)
    if stamp.exists() and stamp.stat().st_mtime > newest:
        return lib_dir
    shutil.rmtree(lib_dir / "gate", ignore_errors=True)
    for cmd in ([_exe(q, "vlib"), "gate"],
                [_exe(q, "vcom"), "-quiet", "-93", "-work", "gate", str(netlist.vho)],
                [_exe(q, "vcom"), "-quiet", "-93", "-work", "gate", str(tb)]):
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


def _write_inputs(path: Path, key: bytes, plaintexts: np.ndarray, extra) -> None:
    with path.open("w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
        for i, p in enumerate(plaintexts):
            f.write(bytes(p).hex() + ("" if extra is None else " " + extra[i]) + "\n")


def _digest(extra) -> str:
    return "" if extra is None else hashlib.sha256("\n".join(extra).encode()).hexdigest()


@dataclass
class Job:
    netlist: Netlist
    lib_dir: Path
    bench: str
    key: bytes
    plaintexts: np.ndarray
    extra: list | None            # per-block text after the plaintext (masks, randomness)
    out: Path
    reg_nets: set
    groups: dict
    period_ps: int
    cycles_per_block: int = 12
    timeout_s: float = 6 * 3600     # Questa can hang without exiting when memory runs out


def _cached(job: Job) -> bool:
    """A chunk is reused only if it was made from exactly the same inputs."""
    if not job.out.exists():
        return False
    with np.load(job.out) as old:
        if not (np.array_equal(old["plaintexts"], job.plaintexts) and bytes(old["key"]) == job.key):
            return False
        stored = str(old["extra_digest"]) if "extra_digest" in old else ""
    return stored == _digest(job.extra)


def run_chunk(job: Job) -> Path:
    """One Questa run on one chunk; returns the cached .npz of its counts."""
    if _cached(job):
        return job.out
    job.out.unlink(missing_ok=True)                 # stale chunk from other inputs
    q = questa_bin()
    d = job.out.with_suffix("")
    d.mkdir(parents=True, exist_ok=True)
    _write_inputs(d / "in.txt", job.key, job.plaintexts, job.extra)
    do = d / "run.do"
    gate_lib = (job.lib_dir / "gate").as_posix()
    do.write_text(
        f"vmap gate {{{gate_lib}}}\n"
        f"vsim -quiet -t 1ps -lib gate -sdftyp /{job.bench}/dut={_local_sdf(job.netlist, job.lib_dir)} "
        f"-gINPUT_FILE=in.txt -gCT_FILE=ct.txt -gCLK_PERIOD_PS={job.period_ps} "
        f"+no_glitch_msg {job.bench}\n"
        "vcd file gate.vcd\n"
        f"vcd add /{job.bench}/dut/*\n"
        "run -all\nquit -f\n", encoding="ascii")
    start = time.perf_counter()
    try:
        r = subprocess.run([_exe(q, "vsim"), "-c", "-do", "run.do"], cwd=d,
                           capture_output=True, text=True, timeout=job.timeout_s)
    except subprocess.TimeoutExpired:
        log = (d / "transcript").read_text(errors="replace") if (d / "transcript").exists() else ""
        raise RuntimeError(f"Questa still running after {job.timeout_s:.0f} s in {d}; "
                           f"end of its transcript:\n{log[-1500:]}") from None
    seconds = time.perf_counter() - start
    if r.returncode or "Errors: 0" not in r.stdout:
        raise RuntimeError(f"Questa failed in {d}:\n{r.stdout[-3000:]}")
    n = len(job.plaintexts)
    counts, groups, settled = gt.count_vcd(d / "gate.vcd", n,
                                           layout(job.period_ps, job.cycles_per_block),
                                           reg_nets=job.reg_nets, groups=job.groups,
                                           settled=True)
    with (d / "ct.txt").open(encoding="ascii") as f:
        cts = np.array([list(bytes.fromhex(line.strip())) for line in f], dtype=np.uint8)
    if len(cts) != n:
        raise RuntimeError(f"{d}: {len(cts)} ciphertexts for {n} blocks")
    np.savez_compressed(job.out, counts=counts, settled=settled, ciphertexts=cts,
                        sim_seconds=seconds, plaintexts=job.plaintexts,
                        key=np.frombuffer(job.key, dtype=np.uint8),
                        extra_digest=_digest(job.extra),
                        **{f"group_{k}": v for k, v in groups.items()})
    shutil.rmtree(d)                       # the VCD is about 1 MB per block
    return job.out


def _group_array(npz, name: str):
    """Group counts of a chunk; the chunks of milestone 6 used fixed names."""
    if f"group_{name}" in npz:
        return npz[f"group_{name}"]
    return npz[{"state": "state", "key": "keyreg"}[name]]


def simulate(netlist: Netlist, key: bytes, plaintexts: np.ndarray, work: Path,
             workers: int = 1, bench: str = "tb_gate_traces", extra: list | None = None,
             groups: dict | None = None, period_ps: int = 20_000,
             cycles_per_block: int = 12, chunk: int = CHUNK,
             timeout_s: float = 6 * 3600) -> dict:
    """Counts for every block, from cached chunks when they exist.

    extra: one string per block, written after the plaintext on its input
    line (V2: mask and round randomness in hex). groups: name -> regex of
    nets whose flip-flop toggles are also counted per cycle.
    """
    groups = groups if groups is not None else {"state": "state_reg", "key": "key_reg"}
    lib_dir = compile_library(netlist, work / "lib", bench)
    reg_nets = gt.register_nets(netlist.vho)
    jobs = []
    for i, start in enumerate(range(0, len(plaintexts), chunk)):
        jobs.append(Job(netlist, lib_dir, bench, key, plaintexts[start:start + chunk],
                        None if extra is None else list(extra[start:start + chunk]),
                        work / "chunks" / f"chunk{i:04d}.npz", reg_nets, groups, period_ps,
                        cycles_per_block, timeout_s))
    (work / "chunks").mkdir(parents=True, exist_ok=True)
    todo = sum(not _cached(j) for j in jobs)
    print(f"gate-level simulation: {len(jobs)} chunks of {chunk}, {todo} to run, "
          f"{workers} in parallel", flush=True)
    t0 = time.perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for n, _ in enumerate(pool.map(run_chunk, jobs), start=1):
            if n % 5 == 0 or n == len(jobs):
                print(f"  {n}/{len(jobs)} chunks ({time.perf_counter() - t0:.0f} s)", flush=True)
    parts = [np.load(j.out) for j in jobs]
    out = {k: np.concatenate([p[k] for p in parts]) for k in ("counts", "settled", "ciphertexts")}
    for name in groups:
        out[f"group_{name}"] = np.concatenate([_group_array(p, name) for p in parts])
    if "state" in groups and "key" in groups:          # names used by milestone 6
        out["state"], out["key"] = out["group_state"], out["group_key"]
    return out | {
        "sim_seconds_total": float(sum(float(p["sim_seconds"]) for p in parts))}
