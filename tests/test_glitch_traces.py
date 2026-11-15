r"""Tests of the VCD toggle counter (sca/glitch_traces.py) on hand-made files."""

import numpy as np
import pytest

from sca import glitch_traces as gt

# small layout: period 10 ps, 1 cycle before the load, 3 cycles per block,
# bins of 5 ps -> 2 bins per cycle, 6 bins per block; block 0 window starts
# at first_load - period = 20 - 10 = 10 ps, block 1 at 40 ps
LAYOUT = gt.TraceLayout(period_ps=10, first_load_ps=20, cycles_per_block=3, bin_ps=5)

VCD = r"""$timescale 1ps $end
$scope module tb $end
$scope module dut $end
$var wire 1 ! clk $end
$var wire 1 " \a~combout\ $end
$var wire 1 # \r~q\ $end
$var wire 1 $ cnt [0] $end
$var wire 1 % key [3] $end
$upscope $end
$upscope $end
$enddefinitions $end
#0
0!
0"
0#
0$
0%
#12
1"
#13
0"
#14
1"
#21
1#
1$
1%
#33
0"
#47
1"
#59
0#
"""


def check(obtained, expected, what):
    assert obtained == expected, f"ECHEC {what}: obtenu {obtained!r}, attendu {expected!r}"


def test_net_kind():
    check(gt.net_kind("\\Mux3~18_combout\\"), 0, "LUT")
    check(gt.net_kind("\\state_reg[0][1]~q\\"), 1, "flip-flop by suffix")
    check(gt.net_kind("key[3]"), None, "port")
    check(gt.net_kind("cnt[0]", {"cnt[0]"}), 1, "flip-flop from the netlist list")
    check(gt.net_kind("\\r~q\\", {"cnt[0]"}), None, "with a list, the suffix alone is not enough")


def test_register_nets_from_netlist_text(tmp_path):
    vho = tmp_path / "n.vho"
    vho.write_text("\\r\\ : dffeas\nPORT MAP (\n\tclk => c,\n\tq => \\r~q\\);\n"
                   "\\cnt[0]\\ : dffeas\nPORT MAP (\n\td => x,\n\tq => cnt(0));\n"
                   "\\a\\ : cycloneive_lcell_comb\nPORT MAP (\n\tcombout => \\a~combout\\);\n")
    check(gt.register_nets(vho), {"\\r~q\\", "cnt[0]"}, "flip-flop nets")


def test_counts_by_hand(tmp_path):
    path = tmp_path / "t.vcd"
    path.write_text(VCD)
    regs = {"\\r~q\\", "cnt[0]"}
    counts, groups, settled = gt.count_vcd(path, 2, LAYOUT, reg_nets=regs,
                                           groups={"r": r"\\r~q"}, settled=True)
    # LUT "a": toggles at 12, 13, 14 (block 0, rel 2,3,4 -> bin 0), 33 (block 0,
    # rel 23 -> bin 4), 47 (block 1, rel 7 -> bin 1). Values at 0 are initial.
    check(counts[0, 0].tolist(), [3, 0, 0, 0, 1, 0], "LUT bins, block 0")
    check(counts[1, 0].tolist(), [0, 1, 0, 0, 0, 0], "LUT bins, block 1")
    # flip-flops: r~q at 21 and 59, cnt[0] at 21 -> block 0 bin 2 gets 2; 59 -> block 1, rel 19 -> bin 3
    check(counts[0, 1].tolist(), [0, 0, 2, 0, 0, 0], "flip-flop bins, block 0")
    check(counts[1, 1].tolist(), [0, 0, 0, 1, 0, 0], "flip-flop bins, block 1")
    # key[3] is a port: never counted
    check(int(counts.sum()), 3 + 1 + 1 + 2 + 1, "total toggles")
    check(groups["r"][:, :].tolist(), [[0, 1, 0], [0, 1, 0]], "group r per cycle")
    # settled: in cycle 0 of block 0 the LUT toggles 3 times (odd) -> 1 net change;
    # 2 toggles would have been 0. Cycle 2 of block 0: 1 toggle -> 1.
    check(settled[0, 0].tolist(), [1, 0, 1], "LUT settled changes, block 0")
    check(settled[0, 1].tolist(), [0, 2, 0], "flip-flop settled changes, block 0")


def test_even_toggles_settle_to_zero(tmp_path):
    vcd = VCD.replace("#14\n1\"\n", "")          # now 2 toggles in cycle 0: back to 0
    path = tmp_path / "t.vcd"
    path.write_text(vcd)
    _, _, settled = gt.count_vcd(path, 2, LAYOUT, reg_nets={"\\r~q\\"}, settled=True)
    check(int(settled[0, 0, 0]), 0, "glitch pulse leaves no settled change")


def test_per_cycle_and_errors(tmp_path):
    c = np.arange(2 * 2 * 6).reshape(2, 2, 6)
    check(gt.per_cycle(c, LAYOUT)[0, 0].tolist(), [0 + 1, 2 + 3, 4 + 5], "per cycle sums")
    empty = tmp_path / "e.vcd"
    empty.write_text("$timescale 1ps $end\n$var wire 1 ! clk $end\n$enddefinitions $end\n")
    with pytest.raises(ValueError):
        gt.count_vcd(empty, 1, LAYOUT)
