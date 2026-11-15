"""Glitch-aware power traces from a gate-level timing simulation (model M2).

The register model (sca/leakage.py) counts the bits a register flips on a
clock edge. A real circuit also burns power in the combinational logic,
and that logic does not switch once per edge: its inputs arrive at
different times through different paths, so a LUT output can toggle
several times before it settles. Those extra toggles are the glitches.

Here the circuit is the post-fit netlist that Quartus wrote for the
Cyclone IV E (one cell per LUT and per flip-flop), with the slow-corner
delays of the SDF file, simulated in Questa. Every net is dumped to a VCD
file; this module counts the value changes in fixed time bins:

    trace[kind, bin] = number of changes in that bin on the nets of that kind
    kind 0 = "comb": LUT outputs (names ending in combout)
    kind 1 = "reg":  flip-flop outputs (the q nets of the dffeas cells)

Every toggle counts 1, whatever the capacitance it drives: a first-order
model, like the register model, but one that sees the glitches.

Block layout, fixed by tb/tb_gate_traces.vhd: block i loads on the rising
edge at load_ps(i) = first_load_ps + i * cycles_per_block * period_ps. Its
window starts one period earlier (the plaintext reaches the input pins on
the falling edge before the load edge) and lasts cycles_per_block periods:
cycle -1 (inputs change), cycle 0 (load edge), cycles 1..10 (rounds).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np

KINDS = ("comb", "reg")
_BS = "\\"


def register_nets(vho_path: Path) -> set[str]:
    r"""Names of the nets driven by a flip-flop (dffeas q output) in a
    Quartus VHDL netlist, written the way a VCD file names them:
    "round_reg(0)" becomes "round_reg[0]", "\state_reg[0][0]~q\" is kept."""
    text = Path(vho_path).read_text(encoding="ascii", errors="replace")
    nets = set()
    for block in re.finditer(r":\s*dffeas\b(.*?)\);", text, flags=re.S):
        m = re.search(r"\bq\s*=>\s*([^,\s()]+(?:\([0-9]+\))?)", block.group(1))
        if m:
            nets.add(re.sub(r"\(([0-9]+)\)$", r"[\1]", m.group(1)))
    if not nets:
        raise ValueError(f"{vho_path}: no dffeas found")
    return nets


def net_kind(name: str, reg_nets: set[str] | None = None) -> int | None:
    """0 for a LUT output, 1 for a flip-flop output, None for anything else
    (ports, I/O buffers, clock control, constants). With reg_nets (from
    register_nets) the flip-flops are known exactly; without, a name ending
    in ~q or _q is taken as a flip-flop output."""
    if reg_nets is not None and name in reg_nets:
        return 1
    n = name.rstrip(_BS).lower()
    if n.endswith("combout"):
        return 0
    if reg_nets is None and (n.endswith("~q") or n.endswith("_q")):
        return 1
    return None


@dataclass
class TraceLayout:
    period_ps: int = 20_000
    first_load_ps: int = 110_000          # 4 reset cycles, start on the 5th falling edge
    cycles_per_block: int = 12
    bin_ps: int = 1_000

    @property
    def bins_per_cycle(self) -> int:
        return self.period_ps // self.bin_ps

    @property
    def bins_per_block(self) -> int:
        return self.cycles_per_block * self.bins_per_cycle

    def window_start_ps(self, block: int) -> int:
        """Start of a block's window: one period before its load edge."""
        return self.first_load_ps - self.period_ps + block * self.cycles_per_block * self.period_ps

    def cycle_of_bin(self, b: int) -> int:
        """-1 for the input cycle, 0 for the load edge, 1..10 for the rounds."""
        return b // self.bins_per_cycle - 1


def count_vcd(path: Path, n_blocks: int, layout: TraceLayout | None = None,
              reg_nets: set[str] | None = None, groups: dict[str, str] | None = None,
              settled: bool = False):
    """Parse a VCD file; return (n_blocks, 2, bins_per_block) int32 counts.

    Only 1-bit wires are used (the netlist is flat, one wire per net). The
    first value of each net (its initialization at time 0) is not a toggle.
    groups: optional {label: regex} on flip-flop net names; the result is
    then (counts, group_counts), group_counts[label] of shape
    (n_blocks, cycles_per_block) with the toggles of the matching
    flip-flops per cycle. Used to check the parser against the register
    model.
    settled: also count, per cycle, the nets whose value at the end of the
    cycle differs from the value at its start (an odd number of toggles).
    That is what a glitch-free circuit would switch; the difference with
    the total is the glitches.
    With groups or settled, the result is (counts, group_counts,
    settled_counts), settled_counts of shape (n_blocks, 2, cycles_per_block)
    or None.
    """
    layout = layout or TraceLayout()
    code_kind: dict[str, int] = {}
    group_rx = {k: re.compile(v) for k, v in (groups or {}).items()}
    code_group: dict[str, str] = {}
    group_counts = {k: np.zeros((n_blocks, layout.cycles_per_block), dtype=np.int32)
                    for k in group_rx}
    seen: set[str] = set()
    period = layout.period_ps
    last_cycle: dict[str, int] = {}          # absolute cycle of the last toggle
    parity: dict[str, int] = {}              # toggles of that net in that cycle, mod 2
    settled_counts = np.zeros((n_blocks, 2, layout.cycles_per_block), dtype=np.int32)

    def close(code: str) -> None:
        cyc = last_cycle.get(code)
        if cyc is not None and parity[code]:
            blk, c = divmod(cyc, layout.cycles_per_block)
            if blk < n_blocks:
                settled_counts[blk, code_kind[code], c] += 1
    counts = np.zeros((n_blocks, 2, layout.bins_per_block), dtype=np.int32)
    t0 = layout.window_start_ps(0)
    block_len = layout.cycles_per_block * layout.period_ps
    time = 0
    in_header = True
    with Path(path).open("r", encoding="ascii", errors="replace") as f:
        for line in f:
            if in_header:
                if line.startswith("$var"):
                    parts = line.split()
                    # $var wire 1 <code> <name> [<index>] $end
                    if parts[2] != "1":
                        continue
                    name = parts[4] + (parts[5] if parts[5] != "$end" else "")
                    kind = net_kind(name, reg_nets)
                    if kind is None:
                        continue
                    code_kind[parts[3]] = kind
                    for label, rx in group_rx.items():
                        if kind == 1 and rx.search(name):
                            code_group[parts[3]] = label
                elif line.startswith("$enddefinitions"):
                    in_header = False
                continue
            c = line[0] if line else ""
            if c == "#":
                time = int(line[1:])
                continue
            if c in "01xXzZuUwWlLhH-":
                code = line[1:].strip()
                kind = code_kind.get(code)
                if kind is None:
                    continue
                if code not in seen:            # initial value, not a toggle
                    seen.add(code)
                    continue
                rel = time - t0
                if rel < 0:
                    continue
                block = rel // block_len
                if block >= n_blocks:
                    continue
                b = (rel - block * block_len) // layout.bin_ps
                counts[block, kind, b] += 1
                if settled:
                    cyc = rel // period
                    if last_cycle.get(code) != cyc:
                        close(code)
                        last_cycle[code], parity[code] = cyc, 0
                    parity[code] ^= 1
                label = code_group.get(code)
                if label is not None:
                    group_counts[label][block, b // layout.bins_per_cycle] += 1
    if not code_kind:
        raise ValueError(f"{path}: no LUT or flip-flop net found")
    if settled:
        for code in list(last_cycle):
            close(code)
    if groups or settled:
        return counts, group_counts, (settled_counts if settled else None)
    return counts


def per_cycle(counts: np.ndarray, layout: TraceLayout | None = None) -> np.ndarray:
    """(N, 2, bins) -> (N, 2, cycles): sum of the bins of each clock cycle."""
    layout = layout or TraceLayout()
    n, k, _ = counts.shape
    return counts.reshape(n, k, layout.cycles_per_block, layout.bins_per_cycle).sum(axis=3)
