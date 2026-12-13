# aes128-sidechannel-lab

[![tests](https://github.com/amine-belkacem/aes128-sidechannel-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/amine-belkacem/aes128-sidechannel-lab/actions/workflows/tests.yml)

I built an AES-128 core in VHDL, attacked it with correlation power
analysis (CPA) on simulated power traces, then protected it three times and
measured how much harder each attack becomes. Everything runs in simulation, with no
FPGA board: GHDL and Questa for the traces, Quartus for the cost in logic.

The question I want to answer with my own numbers: **does a countermeasure
that looks secure with a register-level leakage model still hold once the
glitches of the real netlist are taken into account?**

> **Status: complete (v1.0).** Four cores, the same tooling for all of
> them, and one answer to the question above: **not always.** First-order masking
> passes the register-level t-test with a million traces and fails it at
> gate level after 8 000 traces of one S-box, through its glitches.
> Domain-oriented masking closes that leak (40 000 gate-level traces, no
> first-order leak), and a second-order attack still recovers the key of
> both masked cores.

## Results at a glance

![Overview of the four cores](figures/m9_overview.png)

| Core | Protection | What breaks it here | Cost against V0 |
|---|---|---|---|
| V0 | none | CPA, full key in 632 traces (N90) | reference: 4 890 LE, 1 230 Mbit/s |
| V1 | random dummy rounds, D = 15 | CPA on the integrated rounds, 15 000 traces; 2 005 after a profiled realignment | +18 % logic, 39 % of the throughput |
| V2 | Boolean masking, Trichina gates | first order: glitches (one S-box, \|t\| = 6.94 from 8 000 traces); second order: 200 000 traces | 2 x logic, 45 % of the throughput, 3 968 random bits per block |
| V3 | domain-oriented masking (DOM) | second order only: 150 000 traces (full core), 2 000 (one S-box at gate level) | same logic as V2, 9 x registers, 19 % of the throughput, 5 888 random bits |

What I take from the whole project:

- **A model is only as good as what it leaves out.** The register model
  (M2-M5) predicts the CPA on the unprotected core within 6 %, and within
  9 to 23 % on real FPGA traces (M4). It sees no first-order leak in V2,
  and the post-fit netlist leaks anyway (M7), because 96 % of the
  switching inside the masked S-box is glitches.
- **Hiding buys less than it seems.** Dummy rounds multiply the cost of a
  plain CPA by 28, but only by 3.7 for an attacker who profiles the
  device (M5).
- **Glitch-robust masking works, but it costs latency.** DOM needs fresh
  randomness and a register bank in every multiplication, which takes the
  latency from 11 to 61 cycles. Two shares stop the first order only.
- **Every negative claim comes with a control that fails.** Each test
  that should see nothing is run again with the protection switched off
  or a rule removed, and it must see the leak.

`python scripts/m9_summary.py` builds this figure and
[its numbers](results/m9_summary.json) from the result files of the
milestones. The details, method and limits of each step are below.

## Roadmap

| Milestone | Content | Status |
|---|---|---|
| M1 | AES-128 core (V0), NIST-verified, CI, Quartus area/Fmax | done |
| M2 | Hamming-distance traces from simulation, CPA recovers the key | done |
| M3 | Success rate, guessing entropy, traces needed vs SNR, TVLA | done |
| M4 | Same attack on a public set of real FPGA traces | done |
| M5 | V1: random dummy rounds (hiding) | done |
| M6 | Glitch-aware traces from the post-fit Quartus netlist | done |
| M7 | V2: naive Boolean masking, register model vs glitch model | done |
| M8 | V3: Domain-Oriented Masking, second-order attack | done |
| M9 | Consolidation, v1.0 | done |

## The core (V0)

Iterative architecture: one 128-bit state register, 16 S-boxes working in
parallel, one full round per clock cycle, round keys computed on the fly in
a second 128-bit register.

```text
 plaintext xor key ──► [ state register 128 b ] ──► ciphertext
                              │        ▲
                              ▼        │
                 SubBytes ─ ShiftRows ─ MixColumns* ─ AddRoundKey
                                                         ▲
 key ──► [ round-key register 128 b ] ─► next round key ─┘
                                          (* skipped in round 10)
```

One block takes **11 clock cycles**: one load cycle (plaintext XOR key) and
ten rounds. I picked this structure on purpose. It is the one used by the
public hardware trace sets, and the update of the state register between
round 9 and round 10 is the standard target of a hardware CPA, attacked from
the ciphertext side.

A detail I like: the S-box is not a typed-in table. Both the VHDL package and
the Python model compute it from its definition (inverse in GF(2^8), then the
affine map), each on its own, and the testbench checks that the 256 entries
agree. Quartus evaluates the function at elaboration, so the netlist only
contains the resulting ROM logic.

## Verification

| Test | What it checks | Result |
|---|---|---|
| `tests/test_aes_ref.py` (pytest, 21 tests) | Python reference model: GF(2^8) examples from FIPS-197, S-box, key expansion (FIPS-197 A.1) forwards and backwards, NIST vectors, round states of FIPS-197 appendix B, 10 000 random blocks against pyca/cryptography | pass |
| `tb_aes_pkg` | 256 S-box entries, Rcon, xtime and gf_mul (FIPS-197 examples), ShiftRows, MixColumns | 271 checks pass |
| `tb_aes_kat` | FIPS-197 C.1 and B, SP 800-38A F.1.1 (4 blocks), back to back; latency of 11 cycles; `start` ignored while busy; ciphertext stable after `done` | 15 checks pass |
| `tb_aes_random` | 10 000 random key/plaintext pairs, expected ciphertext from pyca/cryptography (not from my model) | 20 000 checks pass |
| `tb_trace_dump` + model check | 200 encryptions, each of the 12 recorded register values compared to the Python model | 2 400 values match |
| `tests/test_leakage.py`, `tests/test_cpa.py` (13 tests) | Hamming distances worked out by hand, ShiftRows byte mapping, prediction of the true key = real flips, running correlation = `numpy.corrcoef`, key recovered from synthetic traces, **no** key from pure-noise traces | pass |
| `tests/test_metrics.py` (10 tests) | Welch t worked out by hand, TVLA silent on pure noise and alert on a 0.1σ shift, order 2 sees a variance change that order 1 misses, SR/GE/N90 on hand-made rank tables, repeated experiments reproducible and correct | pass |
| `tests/test_real_traces.py` (7 tests) | REASSURE loader on small synthetic .mat files, a single corrupted ciphertext rejected with its row, first-round models worked out by hand, key recovery from first-round round key | pass |
| `tests/test_pairwise.py` (5 tests) | two-byte prediction by hand (SBOX(00) ⊕ SBOX(01) = 1f, HW 5), running correlation = `numpy.corrcoef`, greedy pair selection by hand, all 8 pairs recovered from synthetic traces at 600 traces and **not** at 20 | pass |
| `tb_aes_v1_random`, `tb_trace_dump_v1`, `tests/test_dummy_rounds.py` | V1 core, see [milestone 5](#first-countermeasure-random-dummy-rounds-milestone-5) | pass |
| `tb_aes_v2_random`, `tb_trace_dump_v2`, `tests/test_masking.py` | V2 core, see [milestone 7](#second-countermeasure-first-order-masking-milestone-7) | pass |
| `tb_aes_v3_random`, `tb_trace_dump_v3`, `tests/test_dom.py` | V3 core, every data flip-flop against the model, see [milestone 8](#third-countermeasure-domain-oriented-masking-milestone-8) | pass |
| fault injection | `tb_aes_kat` with one expected bit flipped, and the V1, V2 and V3 benches expecting one cycle less, **must fail** | all four fail as expected |

Every testbench prints `ECHEC <check>: obtenu <value>, attendu <value>` on a
mismatch and ends with `severity failure`, so GHDL returns a non-zero exit
code. The fault-injection run is part of CI: if the checker ever stops
catching errors, CI goes red.

One thing that bit me while writing the tests: FIPS-197 appendix B prints
the intermediate states as 4x4 matrices. I first copied one row by row, but
the register is column-major, so my expected value was the transpose of the
real one. The test caught it on the first run.

## Synthesis (Quartus Prime Lite 25.1, Cyclone IV E EP4CE115F29C7)

Five full compilations with fitter seeds 1 to 5
([raw numbers](results/synthesis_aes128_core.csv)):

| Metric | V0 (unprotected) |
|---|---|
| Logic elements | 4 890 / 114 480 (4 %), identical for the 5 seeds |
| Registers | 262 |
| Memory bits | 0 (the S-boxes are built from LUTs) |
| Fmax, mean ± std | 105.7 ± 2.7 MHz (min 101.8, max 109.2) |
| Latency | 11 cycles per block |
| Throughput at mean Fmax | 105.7 MHz × 128 bit / 11 = 1.23 Gbit/s |

The seed only changes placement, so the logic count does not move while
Fmax spreads over about 7 MHz. That spread is the reason I report five runs
and not one.

All data ports are virtual pins, so these numbers describe the core alone.
Fmax is the slow 1200 mV / 85 °C corner reported by the Timing Analyzer.
The 262 registers are exactly what the architecture predicts: 128 (state) +
128 (round key) + 4 (round counter) + 2 (busy, done).

## First attack (milestone 2)

### From simulation to power traces

`tb_trace_dump` runs the core on random plaintexts and writes the content
of the state register around each clock edge. On an edge where the register
goes from A to B, CMOS dynamic power is roughly proportional to the number
of flipped bits, HD(A, B). One edge gives one sample, so each encryption
gives an 11-sample trace (load edge, then rounds 1 to 10). The simulation is
noise-free, which no oscilloscope is, so I add white Gaussian noise of
standard deviation σ (in bit flips).

Before computing any trace, every recorded register value is compared to
the Python reference model. On the 20 000 encryptions of this run, all
240 000 values match. CI does the same check on 200 encryptions.

### The attack

The target is the last edge, where the register goes from the round-9 state
S9 to the ciphertext C. For ciphertext byte j, `C[j] = SBOX(S9[p]) ^ K10[j]`,
with p the byte that ShiftRows moves to position j. A guess k of the key
byte gives `S9[p] = INV_SBOX(C[j] ^ k)`, and from there the number of bits
of register byte p that flip:

```text
h(k) = HW( INV_SBOX(C[j] ^ k) ^ C[p] )
```

I correlate h(k) with the traces for the 256 guesses (Pearson), keep the
best, do that for the 16 bytes, and run the key schedule backwards from
round key 10 to the cipher key. The attacker only uses the traces and the
ciphertexts.

### Results

Secret key: the FIPS-197 appendix B key, 20 000 traces from GHDL
(`python scripts/m2_first_attack.py`, 15 s of simulation,
[raw numbers](results/m2_first_attack.json)).

| Noise σ | Key recovered | Mean \|ρ\| of correct guess, measured | Theory √(2 / (32 + σ²)) | Traces needed per byte, theory | All 16 bytes ranked first from (this run) |
|---|---|---|---|---|---|
| 0 | yes, 16/16 bytes | 0.2507 | 0.2500 | 427 | 542 traces |
| 8 | yes, 16/16 bytes | 0.1459 | 0.1443 | 1 312 | 1 336 traces |

Two things I did not expect when I started:

- **Even without any noise, about 500 traces are needed, not 10.** The
  guess predicts the flips of one byte, but all 16 bytes of the register
  flip on the same edge. The 15 other bytes act as noise (algorithmic
  noise): variance 2 for the predicted byte against 32 in total, so the
  correlation can never exceed √(2/32) = 0.25. The measured value is 0.2507.
- **The measured correlation matches this simple formula within 1 %**,
  which is a good sign that the trace generation and the attack are both
  right. The traces-needed column uses Mangard's formula (CT-RSA 2004) at
  confidence 1 - 10⁻⁴.

The last column is a single run. It shows the order of magnitude, not a
success rate: the proper statistics are in the next section.

| | |
|---|---|
| ![](figures/m2_correlation_vs_traces.png) | ![](figures/m2_correlation_vs_edge.png) |
| The correct guess (teal) leaves the cloud of 255 wrong guesses after about a thousand traces and settles at the predicted value. | Only the round 9 → round 10 edge leaks information about this key byte, as the model says. |

![All 16 bytes](figures/m2_all_bytes.png)

## Measuring the attack (milestone 3)

One successful run says little: with another set of plaintexts or another
noise draw, the attack may need twice as many traces. So I measure it the
way evaluation labs do.

### Method

- **One pool, many experiments.** GHDL simulates 250 000 encryptions once
  (192 s; all 3 million register values checked against the Python model).
  For each noise level, **100 experiments** each draw their own traces from
  the pool, add their own Gaussian noise and run the full CPA.
- **Success rate (SR)**: fraction of the 100 experiments in which all 16 key
  bytes are ranked first. **N90** is the number of traces from which SR stays
  at or above 90 %. I give it with a 95 % bootstrap interval over the
  experiments, and measure it on a grid of 120 points per curve (about 6 %
  apart at most). My first run had 40 points and the intervals were stuck
  on the grid, which is why I refined it.
- **Guessing entropy (GE)**: mean of log2(rank + 1) of the correct byte. With
  no information the rank is uniform, which gives 6.58 bits, not 8. I first
  labelled the axis "8 bits = nothing learned" and the curves stubbornly
  started at 6.6; the 6.58 is the correct reference.
- **Theory**: Mangard's estimate (CT-RSA 2004) of the traces needed to tell
  one key byte apart, at confidence 1 - 10⁻⁴, with
  ρ = √(2 / (32 + σ²)) from milestone 2.

`python scripts/m3_attack_metrics.py` (about 15 min, [all numbers](results/m3_attack_metrics.json)).

### Results

| Noise σ | Total variance 32 + σ² | N90 per byte [95 % CI] | Mangard, per byte | Ratio | N90 full key [95 % CI] | Ratio full key / Mangard |
|---|---|---|---|---|---|---|
| 0 | 32 | 402 [385, 421] | 427 | 0.94 | 632 [577, 632] | 1.48 |
| 2 | 36 | 458 [438, 480] | 482 | 0.95 | 727 [663, 761] | 1.51 |
| 4 | 48 | 621 [592, 652] | 648 | 0.96 | 1 010 [962, 1 010] | 1.56 |
| 8 | 96 | 1 278 [1 211, 1 278] | 1 312 | 0.97 | 1 873 [1 773, 1 978] | 1.43 |
| 16 | 288 | 3 776 [3 542, 3 776] | 3 968 | 0.95 | 5 537 [5 537, 5 902] | 1.40 |
| 32 | 1 056 | 14 088 [13 073, 14 088] | 14 590 | 0.97 | 22 061 [20 472, 23 773] | 1.51 |

![Traces needed against noise](figures/m3_n90_vs_noise.png)

What I take from it:

- **Per byte, the theory holds within 6 % over a 33x range of total variance (32 to 1 056).**
  Traces needed grow linearly with the total variance of the sample, as
  N ∝ 1/ρ² predicts: doubling the noise variance doubles the attack cost.
- **The full key costs about 1.5x more than one byte**, at every noise
  level. That is expected: all 16 attacks must succeed at the same time, so
  each byte needs a per-byte success rate of 0.9^(1/16) = 99.3 %, not 90 %.
- These numbers are the baseline that every countermeasure is compared
  to in milestones 5, 7 and 8.

| | |
|---|---|
| ![](figures/m3_success_rate.png) | ![](figures/m3_guessing_entropy.png) |

### Leakage assessment (TVLA)

An attack answers "can *this* attack break it?". TVLA answers a broader
question: "does the power consumption depend on the data at all?". I run
40 000 encryptions where each block is either a fixed plaintext or a random
one (coin flip), add noise σ = 8, and compare the two groups with Welch's
t-test on every clock edge. |t| > 4.5 means the device leaks. As a control,
I split the random group in two at random: that test must stay below 4.5.

![TVLA on V0](figures/m3_tvla.png)

- **V0 leaks on 10 of the 11 edges**, up to |t| = 133 on the last round. The
  test crosses 4.5 after only 43 traces. The control never exceeds 1.92.
- **The one edge that passes (R4, t = -0.8) is not a sign of protection.**
  For the fixed plaintext, the register flips exactly 64 bits on that edge,
  which is precisely the average for random plaintexts (64.06). The means of
  the two groups are equal, so a test on means cannot separate them. I
  checked it from the register values before writing it down. TVLA can miss
  a leak; it cannot invent one.

## Real traces (milestone 4)

Simulated traces only prove that my tools agree with my own model. To check
them against a real device without buying a board, I used a public data set:
the REASSURE *AES-128 32-bit FPGA* traces (UCLouvain, Zenodo,
[doi:10.5281/zenodo.2541682](https://doi.org/10.5281/zenodo.2541682),
CC BY 4.0). It is a Sakura-G board with a Spartan-6, an iterative AES-128
with a **32-bit datapath** (4 S-boxes, 8 clock cycles per round), measured
at 125 MS/s with the clock at 4 MHz: 100 000 traces of 2 500 samples, one
fixed key, random plaintexts.

The traces are **not** in this repository. `scripts/m4_real_traces.py`
downloads the five files (116 MB) from Zenodo and checks their MD5.

### Two surprises in the data set

- The files are MATLAB 5 MAT-files, not HDF5 as the notice says, so
  `scipy.io.loadmat` reads them and `h5py` does not.
- The key printed in the notice ends in `…0f a0`; the key stored in the
  files ends in `…0e 0f 10`. The stored key reproduces all 20 000
  ciphertexts of a file, the printed one none. My loader re-encrypts every
  plaintext and refuses a file if a single ciphertext does not match: an
  attack on mislabelled data would give meaningless numbers.

### Method: choose on one file, attack on the others

To avoid tuning the attack on the data it is scored on, I split the set:
**file 0 (20 000 traces) is only used to choose** the leakage model, the
byte pairs and the sample windows, with the known key. **Files 1 to 4
(80 000 traces) are only used to attack**, with everything frozen.

### The single-byte models fail, and why

The register model of M2 does not apply here: this core does not update a
128-bit register once per round. I tried five single-byte models on file 0
(last round and first round, Hamming weight and Hamming distance). The best
one, HW(SBOX(P ⊕ K)) on the first round, ranks only **5 of 16 bytes first
on file 0, and 4 of 16 on all 80 000 attack traces**. Two reasons, both
visible in the middle panel below:

- the correlations are tiny (|ρ| ≈ 0.05 at best), and
- strong spurious peaks appear when the plaintext is loaded (around sample
  100): there the trace depends on HW(P), which is correlated with the
  prediction of *every* key guess, so wrong guesses can win.

### Two-byte model

In a 32-bit datapath, each 8-bit lane of the state register receives four
S-box outputs one after the other, in ShiftRows order. What dissipates is
the flip **from one S-box output to the next in the same lane**, and that
flip depends on two key bytes:

    h(Ka, Kb) = HW( SBOX(P[a] ⊕ Ka) ⊕ SBOX(P[b] ⊕ Kb) )

The attack then guesses the pair: 65 536 hypotheses instead of 256, with a
correlation 5 to 10 times higher. I computed this model for all 120 byte
pairs on file 0 (with the known key) and kept 8 disjoint pairs, strongest
first. The map shows the structure of the core without any knowledge of its
source: the 8 pairs are exactly consecutive bytes of the four lanes
`[0, 4, 8, 12]`, `[5, 9, 13, 1]`, `[10, 14, 2, 6]`, `[15, 3, 7, 11]`, and
their peaks sit in two clock cycles of the first round (around samples 326
and 388).

| | |
|---|---|
| ![](figures/m4_leakage_location.png) | ![](figures/m4_pair_map.png) |
| Top: mean trace, 10 rounds visible. Middle: best single-byte model, weak, with the plaintext-loading artefact near sample 100. Bottom: the 8 chosen pairs, \|ρ\| up to 0.53, and the attack windows (31 samples each). | \|ρ\| of the two-byte model for every pair of key bytes on file 0. Violet: the 8 pairs kept by the greedy selection. |

### Results (files 1 to 4)

100 experiments, each on 1 500 traces drawn at random from the 80 000
attack traces, success rate and guessing entropy at 60 trace counts, N90
with a bootstrap 95 % confidence interval (same code as M3).

| Quantity | Value |
|---|---|
| Single-byte baseline, all 80 000 traces | 4/16 bytes right |
| Two-byte CPA, N90 for the **full 128-bit key** [95 % CI] | **373 traces** [373, 432] |
| Two-byte CPA, N90 per pair [95 % CI] | 278 traces [259, 299] |
| N90 of each pair | 92 to 347 traces |
| Success rate at 1 500 traces | 100/100 experiments |
| Measured N90 / Mangard estimate from ρ on file 0 | median 1.16 (1.09 to 1.23) |
| One plain attack on the first 1 500 attack traces | key `ca08…0e0f10` recovered, correct |

![Two-byte CPA on the real traces](figures/m4_attack_real_traces.png)

- **The full key falls with about 400 real traces**, where the single-byte
  attack does not get it with 80 000.
- **The formula of Mangard, fed with ρ measured on file 0, predicts the
  traces needed on the other four files within 9 to 23 %**, always slightly
  optimistic. In M3, on simulated traces, it was within 3 to 6 %. The
  formula ignores the 65 535 wrong hypotheses that compete with the right
  one; with 65 536 instead of 256 the competition is harder, which fits a
  measured value a little above the estimate.
- Pair (2, 6) is the weakest point of this implementation: 92 traces.

## First countermeasure: random dummy rounds (milestone 5)

V1 (`rtl/aes128_core_v1.vhd`) is a *hiding* countermeasure: it does not
change what leaks, only **when** it leaks. Each block runs D dummy rounds
on random data next to the 11 real operations (the load, then rounds 1 to
10), with the same round logic. The latency is constant, D + 12 cycles,
so the timing does not give the position away.

### Where to put the dummy rounds

Before writing any VHDL I computed, exactly, where the attacked operation
lands for three placements (`sca/dummy_rounds.py`). If it sits in slot s
with probability p_s, a CPA on the best single slot needs 1/p_max² times
more traces, and a CPA on the sum of the slots (integration) 1/Σp_s² times
more, if all slots have the same variance. The attacker picks the weaker of
the two natural targets, the load and round 10:

| D | coin per slot | uniform interleaving | random start (V1) |
|---|---|---|---|
| 3 | 1.02 | 1.54 | **4** |
| 7 | 1.42 | 2.24 | **8** |
| 15 | 3.0 | 3.63 | **16** |
| 63 | 3.0 | 11.97 | **64** |

*Traces factor of the integration attack on the weaker target.*

- **A fair coin per slot hides almost nothing.** The dummies are spent
  early, so round 10 lands in the last slot most of the time, and the load
  is in slot 1 half of the time whatever D is: the factor never passes 3.
- **Uniform interleaving is better, but round 10 is the last of 11 random
  positions**, so it still piles up at the end.
- **A random start** (delta dummy rounds, uniform in 0..D, then the 11 real
  operations in a row, then D − delta dummy rounds) spreads both targets
  uniformly over D + 1 slots: factor D + 1, and (D + 1)² for a single slot.
  This is what V1 implements. Its known weakness: the real operations stay
  together, so finding one of them realigns all of them. I measured that
  below.

![Placements](figures/m5_placements.png)

### The core

One round unit and one key-schedule unit, shared through multiplexers
between the real registers and two dummy registers (state and key) loaded
with 256 random bits at each start. The plaintext is latched at start and
loaded into the state at slot delta + 1, so the key whitening is hidden
too. The ciphertext port stays at zero until `done`. The random bits come
from two ports (`rnd`, 256 bits, and `rnd_delay`); the random number
generator behind them is outside the core and not counted in the area.

The rule I kept: **every slot must flip two 128-bit registers**, or one
trace shows where the real work is.

| Slot | Registers that flip |
|---|---|
| dummy round | dummy state + dummy key |
| load | state + dummy key |
| real round | state + round key |

My first version did not advance the dummy key in the load slot. The
register dump showed it at once: about 64 flips in that slot, about 128
everywhere else, a marker for delta readable in a single trace. I fixed it
before running any attack.

### Verification

- `tb_aes_v1_random`, for D = 0, 3 and 15: 10 000 random blocks each,
  ciphertext against pyca/cryptography, latency exactly D + 12 cycles,
  ciphertext port at zero while busy, every delay 0..D exercised (30 000
  checks per D). With `--inject-fault` the expected latency is off by one
  cycle and the run must fail; CI checks that it does.
- `tb_trace_dump_v1` reads the five internal registers through VHDL-2008
  external names and writes the flips of each one on every edge. A Python
  model of the core recomputes them: 200 blocks × 15 edges × 5 registers
  match exactly, in CI. The attack pools are checked the same way (first
  200 blocks of each).
- `tests/test_dummy_rounds.py` (19 tests): the three placements worked out
  by hand for small D (with D = 1 and uniform interleaving, round 10 is in
  slot 11 with probability 1/12), the flips of the FIPS-197 C.1 block slot
  by slot (load slot: HW(P ⊕ K) = 32), a corrupted dump caught with its
  block, edge and register, and the signed score needed by the load model.

### Attacks on V1

One pool of 200 000 GHDL encryptions per D, with no added noise: the trace
is the total number of flipped bits of the five data registers on each
edge, so the dummy registers provide the noise. 100 experiments per attack,
N90 with a bootstrap 95 % interval, as in M3.

- **Integration on round 10**: sum of the D + 1 slots where round 10 can be.
- **Best single slot on round 10**: CPA on each of these slots, best |ρ|.
- **Integration on the load**: the state register goes from the previous
  ciphertext C′ to P ⊕ K, so it flips HW(C′ ⊕ P ⊕ K) bits. The model is
  linear in K: the complement of the right key gives exactly −ρ, so the
  score is the signed correlation.

| D | ρ, round 10 sum: measured / theory | N90 per byte, round 10 sum | N90 full key, round 10 sum [95 % CI] | N90 full key, single slot | N90 full key, load sum |
|---|---|---|---|---|---|
| 0 | 0.250 / 0.251 | 314 | 541 [494, 541] | same attack | 2 346 |
| 3 | 0.105 / 0.105 | 1 800 | 3 293 [2 918, 3 293] | 6 878 | 7 877 |
| 7 | 0.071 / 0.071 | 4 155 | 7 102 [6 212, 7 102] | theory: 44 801 per byte | 17 190 |
| 15 | 0.049 / 0.050 | 8 356 | **15 000** [12 959, 15 000] | theory: 191 602 per byte | 42 924 |

The single-slot attack at D = 7 and 15 would need more traces than the
pool holds, so only its theory is given (its measured correlation matches
the theory: 0.0250 / 0.0248 and 0.0119 / 0.0120).

![Traces needed against D](figures/m5_traces_needed.png)

- **The theory holds**: the correlation of the right key, measured on the
  whole pool, matches the prediction within 2 % for every attack and every
  D. The prediction needs no key: the signal Var(h) = 2 is diluted by
  1/(D + 1), and the noise is the variance of the attacked sample, measured.
- **D = 15 multiplies the traces needed by about 28** (full key, 541 →
  15 000), not 16: the integrated sample adds D + 1 slots of variance 64
  each, against 32 for the single real slot. A single-slot attacker is much
  worse off (×450 in theory), so integration is the attack to beat.
- The load edge, a target I had not used before, is weaker than round 10.
  The model is linear, so wrong keys close to the right one correlate too,
  which is why it needs about 1.5 times what the Mangard formula says. It
  was there in V0 as well.

### The weak point: the real rounds can be found

With a fixed key, the round keys are fixed too: a real round flips the
state (random, variance 32) plus a **constant** number of key bits, where a
dummy round flips two random registers (variance 64). Ten consecutive
low-variance slots mark the real computation. I tried to read delta from
a single trace:

| D | chance | unprofiled (window closest to the mean) | profiled (Gaussian templates) | N90 full key after profiled realignment |
|---|---|---|---|---|
| 3 | 25 % | 33 % | 78 % | 946 |
| 7 | 12.5 % | 21 % | 67 % | 1 353 |
| 15 | 6.25 % | 13 % | **55 %** | **2 005** [2 005, 2 250] |

- **Without profiling it does not pay**: realigning on the guessed delta
  gives a lower correlation than plain integration.
- **With profiling** (an identical device with the same key and known
  delta; templates built on half of the pool, tested on the other half),
  delta is right in 55 % of the traces at D = 15, and the full key falls
  with about 2 000 traces instead of 15 000. **Against this attacker V1
  only buys a factor 3.7 over D = 0.**
- More dummy rounds are not the fix: the key register itself must stop
  being predictable. That is what masking (V2, V3) does.

### TVLA

Fixed against random plaintexts, 40 000 traces, no added noise:

| | D = 0 | D = 15 |
|---|---|---|
| \|t\| at the start edge (plaintext register, no key involved) | 131 | 131 |
| max \|t\|, all other slots | 290 | 21.8 |
| traces until \|t\| > 4.5 on those slots | 20 | 2 238 |

![TVLA on V1](figures/m5_tvla.png)

Hiding lowers the statistic, but **V1 still fails TVLA**, as it should:
the leakage is still there, only spread out.

### Cost (Quartus, 5 seeds per D)

| | V0 | V1, D = 0 | D = 3 | D = 7 | D = 15 |
|---|---|---|---|---|---|
| Logic elements | 4 890 | 5 735 | 5 758 | 5 760 | 5 761 |
| Registers | 262 | 649 | 654 | 656 | 658 |
| Fmax, mean ± std (MHz) | 105.7 ± 2.7 | 101.4 ± 1.3 | 101.4 ± 1.4 | 101.6 ± 0.6 | 101.1 ± 1.0 |
| Latency (cycles) | 11 | 12 | 15 | 19 | 27 |
| Throughput (Mbit/s) | 1 230 | 1 082 | 866 | 685 | 479 |
| Random bits per block | 0 | 256 | 258 | 259 | 260 |

![Cost of V1](figures/m5_cost.png)

The area is paid once (three more 128-bit registers and the multiplexers,
+18 % logic) and does not grow with D; D costs throughput. At D = 15 the
core runs at 39 % of the V0 throughput, for a factor 28 against an
unprofiled attacker and 3.7 against a profiled one.

## Traces with glitches (milestone 6)

Up to here every trace counted register flips only: one number per clock
edge, as if the combinational logic switched once and cleanly. A real
netlist does not. Between two edges each LUT output can toggle several
times while its inputs arrive at different moments. Those glitches are what
breaks naive masking (M7), so before building it I need traces that contain
them.

### Method

1. `syn/export_netlist.tcl` compiles V0 with the same settings as the
   synthesis runs (fitter seed 1) and has Quartus write the post-fit
   netlist (`.vho`) and its delays (`.sdo`, slow corner 1200 mV / 85 °C).
2. `scripts/gate_sim.py` simulates that netlist with the delays in Questa
   (`-t 1ps`, SDF back-annotation), driven by `tb/tb_gate_traces.vhd`, a
   20 ns clock and one block every 12 cycles. Questa dumps every net of the
   core to a VCD file.
3. `sca/glitch_traces.py` turns the VCD into traces: it counts the toggles
   of each net in 1 ns bins, separately for LUT outputs and flip-flop
   outputs (the 262 `dffeas` cells of the netlist). It also counts, per
   clock cycle, the nets that end the cycle with a new value (an odd number
   of toggles): that is what a glitch-free circuit would do. Total minus
   settled is the glitch part.

Each toggle weighs 1. It is a first-order power model: no load capacitance,
no difference between a rising and a falling edge.

I tried GHDL first. It compiles the Intel VITAL cell models and, once the
extended identifiers are renamed, accepts the SDF, but it simulated fewer
than 20 blocks in 13 minutes. Questa (the free Starter edition shipped with
Quartus Lite) needs about 3.8 s per block. Its licence allows one session at
a time, so the 3 000 blocks ran one after another: 3 h 10 min.

### Verification

- All 3 000 ciphertexts from the gate-level netlist are correct.
- The flip-flop toggles counted in the VCD for the 128 state bits and the
  128 key bits are **exactly** the Hamming distances of the register model
  used since M2, on 66 000 clock edges. The register traces of M2 to M5
  are therefore the flip-flop part of these traces.
- `tests/test_glitch_traces.py` checks the counter on a hand-made VCD
  (bins, LUT / flip-flop split, settled values, a glitch pulse that leaves
  no change).

### How much of the switching is glitches

| Per round cycle (mean over 3 000 blocks) | Toggles |
|---|---|
| LUT outputs, all toggles | 8 341 |
| LUT outputs, settled changes only | 2 274 |
| Flip-flop outputs | 131 |

**73 % of the LUT toggles are glitches**, and the combinational logic
toggles 64 times more often than the registers. All of it happens in the
first 10 ns after the clock edge.

![Switching activity in time](figures/m6_activity.png)

### Which model explains the round-10 cycle

Correlation of the correct key with each leakage, mean over the 16 bytes,
3 000 traces:

| Activity in the round-10 cycle | register HD | S-box output HD | sum of both |
|---|---|---|---|
| Flip-flops | 0.252 | 0.010 | 0.183 |
| LUTs, all toggles | 0.234 | 0.013 | 0.172 |
| LUTs, settled changes only | 0.130 | 0.062 | 0.134 |
| LUTs, glitches only | 0.231 | 0.005 | 0.165 |

The register Hamming distance stays the best model even for the LUTs, and
it explains the glitches better than the settled values (0.231 against
0.130). That is consistent with how glitches arise: the more register bits
flip at the edge, the more LUT inputs change, the more transient toggles
downstream. The S-box output model only shows up on the settled values
(0.062); in the total it is lost under the glitches.

![Correlation in time](figures/m6_correlation_in_time.png)

### Attacks on the glitch traces

CPA with the register-HD model, 100 experiments that reshuffle the same
3 000 traces:

| Trace | ρ | N90 per byte | N90 full key (95 % CI) |
|---|---|---|---|
| Flip-flops, round-10 cycle | 0.252 | 313 | 539 (492 to 590) |
| LUTs, round-10 cycle | 0.234 | 380 | 665 (606 to 730) |
| LUTs, 20 bins of 1 ns | 0.254 | 406 | 639 |
| All nets, round-10 cycle | 0.234 | 379 | 663 (604 to 663) |

N90 lies on a grid of 60 budgets about 10 % apart, so some intervals
collapse to a single grid point, and they are optimistic because all
experiments reuse the same 3 000 traces.

On the unprotected core the glitches do not open a new door: the full key
falls after about 650 traces, close to the 539 of the flip-flops alone.
The LUT activity carries the same register-HD leak, buried in 70 times more
algorithmic variance (standard deviation 396 toggles against 6). What
matters for the next milestones is the other observation: glitches are most
of the switching and they follow the register transitions. A masking scheme
proven secure on register values can leak through them.

### Limits

- One netlist (one fitter seed), one corner (slow, 85 °C) and a 20 ns
  clock. Another placement changes the glitch pattern.
- Every toggle counts 1: no capacitance per net, no rising/falling
  difference, no supply noise. Real power is a weighted sum of these
  counts.
- 3 000 traces, limited by the simulation time.

## Second countermeasure: first-order masking (milestone 7)

V2 splits the state into two shares, `state = s0 xor s1`, with a fresh
128-bit mask per block. ShiftRows, MixColumns and AddRoundKey are linear,
so each share goes through them on its own. The S-box is the hard part.
I compute it in the composite field GF((2^4)^2), where the inversion only
needs GF(2^4) multiplications, and every multiplication of two shared
values is a Trichina gate:

```text
c0 = (((r xor a0*b0) xor a0*b1) xor a1*b0) xor a1*b1        c1 = r
```

Each partial sum is masked by the fresh nibble `r`, so every wire, taken
alone, is independent of the secret. Five gates per S-box plus one refresh
(the two operands of `d^2 * d^4` come from the same sharing): 24 random
bits per S-box, 384 per round, 3 968 per block. The key schedule is not
masked. This is the textbook "naive" masking: secure on paper, with no
control over when the signals arrive.

One synthesis detail matters. Without care, Quartus may factor
`a0*b0 xor a0*b1` into `a0*(b0 xor b1) = a0*b`, an unmasked value in one
LUT. Every product and partial sum of the gate carries the `keep`
attribute, so the netlist keeps the structure of the equations and only
the timing can betray it.

### Verification

- `sca/masking.py` is a bit-exact model. `tests/test_masking.py` checks:
  - the field map is an isomorphism;
  - the masked S-box gives S(x) for all 256 inputs;
  - the VHDL constants match the Python ones;
  - with zero randomness, the model falls back to the V0 state.
- The same test enumerates **every** input and every value of the
  randomness involved, for the first 23 wires of the S-box. Each
  distribution is the same whatever the secret. A negative control (the
  factored product `ah0 * al`) must fail that check, and it does.
- GHDL: the V2 bench passes 1 000 random blocks with random masks
  (ciphertext, latency 11, port at zero while busy), and the dump of both
  share registers matches the Python model on 200 blocks x 11 edges.

### Register model: the masking does its job, at first order

Fixed against random plaintext, 1 000 000 blocks, flips of both share
registers per edge (`scripts/m7_masking.py`, part 1):

| | max \|t\|, order 1 | max \|t\|, order 2 | CPA round 10, bytes found |
|---|---|---|---|
| V2, masks on | 2.55 | 58.3 | 0 / 16 |
| V2, masks forced to 0 (control) | 1 474 | 504 | 16 / 16 |

![TVLA, register model](figures/m7_tvla_register.png)

The first-order test passes with a million traces. The second order fails,
as expected: both share registers switch in the same clock cycle, and an
attacker who sees the sum of their flips sees a variance that depends on
the data.

### Gate level, full core: 98 % glitches, and too slow to simulate

I ran the post-fit netlist of V2 in Questa as in M6 (40 ns clock, the
slow-corner Fmax is 47 MHz):

| Per round cycle | V0 (M6) | V2 |
|---|---|---|
| LUT toggles | 8 341 | 112 302 |
| LUT settled changes | 2 274 | 2 614 |
| Share of glitches | 73 % | **97.7 %** |

The chained Trichina gates multiply the glitches: 13 times more toggles
than V0 for about the same number of real value changes. The cost is
132 s of simulation per block, so I stopped at 100 blocks. They are all
right, and every share-register flip matches the model. On those 100
blocks the first-order t-test peaks at 7.5, but in the cycle before the
load edge. That is where the bench drives the new plaintext onto the input
ports, so it is a leak of the public plaintext, not of the key. In the
load and round cycles the maximum is 2.5. 100 blocks are far too few to
conclude anything about the S-boxes.

### Gate level, one masked S-box: the glitches leak

To get enough traces I evaluated the gadget alone, which is the usual
practice: `rtl/masked_sbox_reg.vhd` puts one masked S-box between an
input and an output register. Quartus places and routes it, Questa
simulates it with its SDF delays, 0.11 s per trace. The shares are made
by the bench, so no unmasked value crosses the ports. Each trace is
`x = p xor k`, with a fixed key byte `k`, fixed `p = 0` or random `p`
chosen at random per trace, and fresh masks every time.

- All 40 000 outputs are right, and both output shares match the Python
  model bit for bit.
- 95.7 % of the 2 225 LUT toggles per trace are glitches.
- Control with the masks at zero (2 000 traces): |t| = 31 after 100
  traces, on the toggles and on the settled values alike.

TVLA with masks on, 40 000 traces:

| Activity | max \|t\|, order 1 | max \|t\|, order 2 |
|---|---|---|
| LUT toggles, glitches included, 1 ns bins | **6.94** (from 8 000 traces) | 14.1 |
| LUT settled changes only, per cycle | 0.37 | 14.0 |
| Flip-flop toggles, per cycle | 2.52 | 13.1 |

![TVLA on one masked S-box](figures/m7_tvla_sbox.png)

This is the result M6 was built for. Without the glitches (settled values
only), the first-order test passes, exactly as the register model
predicts. With the glitches, it fails, 16 to 20 ns after the edge, at the
end of the combinational path, where the inverse is computed.

Which value leaks? I ran a CPA on the 19 959 random-input traces, with one
model per unmasked value a Trichina gate can show for a moment (Hamming
weight, all 80 bins):

![CPA on one masked S-box](figures/m7_cpa_sbox.png)

Only one model finds the key byte: `d^-1`, the output of gate 3
(`d^6 * d^8`). ρ = 0.045 against 0.028 for the best wrong guess, rank 0
from 4 000 traces on. The S-box input and output models stay at random
ranks. The glitch leaks the intermediate that the third gate computes when
its fresh mask `r` arrives after the products.

### Cost (Quartus, 5 seeds)

| | V0 | V1, D = 15 | V2 |
|---|---|---|---|
| Logic elements | 4 890 | 5 761 | 9 767 |
| Registers | 262 | 658 | 391 |
| Fmax, mean ± std (MHz) | 105.7 ± 2.7 | 101.1 ± 1.0 | 47.2 ± 0.2 |
| Latency (cycles) | 11 | 27 | 11 |
| Throughput (Mbit/s) | 1 230 | 479 | 549 |
| Random bits per block | 0 | 260 | 3 968 |

Masking doubles the area and halves the clock: four Trichina gates in
series sit on the critical path of every round. A countermeasure that passes the
register-level test at a million traces fails at the gate level with 8 000
traces of a single S-box. Glitch-robust masking (V3, Domain-Oriented
Masking) adds a register stage inside each multiplication to stop exactly
this.

### Limits

- The gate-level evidence of a leak comes from one S-box, not from the
  full core: 132 s per block of the full core is out of reach here. In the
  core the 15 other S-boxes add algorithmic noise, so more traces would be
  needed there.
- One netlist per circuit (fitter seed 1), slow corner, every toggle counts
  1, no measurement noise: the numbers of traces are those of a perfect
  probe on a first-order model.
- The univariate second-order leak of the register model comes from two
  share registers switching together. DOM alone does not change that.

## Third countermeasure: domain-oriented masking (milestone 8)

M7 showed where V2 breaks: a Trichina gate is only safe if its wires
settle in the right order, and in an FPGA they do not. V3 keeps the same
two-share masking but builds the S-box with domain-oriented masking (DOM,
Groß, Mangard and Korak, 2016). Share 0 and share 1 are two "domains".
A product that mixes them is masked with a fresh nibble and stored in a
flip-flop before it can meet anything else:

```text
c0 = a0*b0  xor  [a0*b1 xor z]reg        c1 = a1*b1  xor  [a1*b0 xor z]reg
```

Glitches cannot cross a flip-flop. Whatever order the wires settle in, a
gate can only combine values that are already independent of the secret.

### Three rules, each checked by removing it

Registers alone are not enough. While building the S-box I ended up with
three rules, and every one of them is needed:

1. **Refresh dependent inputs.** `d^2 * d^4` (and later `d^6 * d^8` and
   `ah * d^-1`) multiplies two values that come from the same sharing. One
   operand gets a fresh mask and its own register first.
2. **Register the integration.** The shares of `d` (inner term xor cross
   term) are stored in a bank of their own before they feed the next
   multiplication. Otherwise a gate in the next layer sees the inner and
   cross terms of both domains at once.
3. **No combinational path from both shares.** The map into the composite
   field mixes all 8 bits of a byte. If it sits between the state register
   and the first product, that product sees both full shares. So the state
   register holds the shares already in the composite-field basis.

The S-box becomes a five-bank pipeline (A to E), each bank loaded once per
round by its own enable:

```text
state  t0, t1 (composite-field basis)
A      ah*al (DOM), refreshed copies of ah and ah+al         z0, ra, rs
B      d = integrated shares; d^2, d^4 + r1, d^8 + r2         r1, r2
C      d^6 = d^2 * d^4 (DOM)                                  z2
D      d^-1 = d^6 * d^8 (DOM)                                 z3
E      high and low nibbles of the inverse (DOM)              z4, z5
```

A round takes 6 cycles (five banks, then the state register), so a block
takes 61. The S-box uses 36 random bits per round, 576 for the 16 S-boxes,
and a block needs 5 888 random bits in total, mask included.

To check the rules, `sca/dom.py` describes the S-box as a small netlist
(inputs, combinational nodes, flip-flops). For every node, the
glitch-extended probe is the set of flip-flops in its combinational cone,
i.e. everything a glitch on that node could show. A chi-square test then
checks that the joint value of those flip-flops is independent of the
S-box input, over 16 inputs x 1 048 576 random runs. Then I remove one rule
at a time:

| Design | Probes | Worst z | Worst probe sees |
|---|---|---|---|
| V3, all three rules | 62 | **3.3** | (noise) |
| no refresh of `d^4` | 62 | 2 554 756 | `d0^2` and `d1^4`: both shares of `d` |
| no integration register (bank B) | 53 | 225 978 | inner and cross terms of both domains |
| state in the AES basis | 57 | 717 824 | both full input shares |

![Probe test](figures/m8_probe_test.png)

The z of the real design stays within noise (fail above 6). Each broken
variant fails with z between 225 000 and 2.5 million, on exactly the gate the
rule is about. The test only covers single probes on one S-box, with no
transitions. It is a design check, not a proof.

### Verification

- `tests/test_dom.py` checks the DOM S-box on all 256 inputs with random
  masks, the V3 model against AES on 300 blocks, the new VHDL constant
  (`FROM_TOWER`), the packing of the random port, and the probe test with
  its three negative controls.
- GHDL: the V3 bench passes with random masks (ciphertext, latency 61,
  output port at zero while busy). The dump of **every** data flip-flop
  (2 states x 128 bits + 16 S-boxes x 120 bits = 2 176 bits) matches the
  Python model on 100 blocks x 61 edges.
- Negative controls: the latency check fails when 60 cycles are expected,
  one flipped bit in the dump is reported, and a probe threshold set too
  low fails the test.

### Register model: same picture as V2

Fixed against random plaintext, 1 000 000 blocks, flips of all data
flip-flops at each of the 61 edges:

| | max \|t\|, order 1 | max \|t\|, order 2 |
|---|---|---|
| V3, masks on | 2.43 | 65.9 |
| V3, masks forced to 0 (control) | 1 753 | 511 |

![TVLA, register model of V3](figures/m8_tvla_register.png)

### Gate level, one DOM S-box: the glitches no longer leak

Same method and same bench as M7: `rtl/dom_sbox_reg.vhd` puts one DOM
S-box between registers, and Quartus places and routes it (seed 1). Questa
runs it with its SDF delays, 40 ns clock, 7 cycles per trace. Inputs are
`x = p xor k`, with fixed `p = 0` or random `p`, and fresh masks for every
trace.

- All 40 000 outputs are right, and both output shares match the model.
- 687 LUT toggles per trace, 58 % of them glitches (the Trichina S-box
  had 2 225 and 96 %). The registers stop the glitch cascades.
- About 0.05 s of Questa per trace, half of what M7 needed.
- Control with masks at zero (2 000 traces): |t| = 29 after 100 traces.

| Activity, 40 000 traces | max \|t\|, order 1 | max \|t\|, order 2 |
|---|---|---|
| LUT toggles, glitches included, 1 ns bins | **2.88** | 22.2 (from 2 000 traces) |
| LUT settled changes only, per cycle | 2.94 | 23.6 |
| LUT glitches only, per cycle | 2.41 | 30.4 |
| Flip-flop toggles, per cycle | 1.76 | 25.7 |

![TVLA, DOM S-box against the Trichina S-box](figures/m8_tvla_sbox.png)

The Trichina S-box crossed 4.5 after 8 000 traces. The DOM S-box stays
below 3 with 40 000, glitches included. CPA on the 19 875 random-input
traces, with the same seven models of unmasked values as in M7 (Hamming
weight, all 280 bins):

| Model | first order: rank | second order: rank |
|---|---|---|
| `x`, S-box input | 95 | 127 |
| `d`, norm | 79 | **0, from 2 000 traces** |
| `d^6` | 227 | **0, from 6 000** |
| `d^-1` (the value that broke V2) | 145 | **0, from 6 000** |
| inverse, high nibble | 200 | 58 |
| inverse, low nibble | 133 | 113 |
| `S(x)`, output | 168 | 47 |

At first order nothing comes out: for every model the correct key byte
correlates less than the best wrong guess. At second order (each bin
centered over the traces, then squared), the key falls in 2 000 traces
with the model `d`. Its two shares sit in the bank B registers and switch
in the same cycle, so the variance of the toggle count depends on `d`.

### Second-order attack on the full core (register model)

Two shares only buy first-order security, and DOM does not change that. I
attacked the last state edge of V2 and V3 in the register model with
1 000 000 random blocks: centered square of the flips of both share
registers, against the Hamming distance of the targeted byte. Gaussian
noise is added to show how fast it hurts:

| Traces for all 16 bytes of K10 | σ = 0 | σ = 8 | σ = 16 |
|---|---|---|---|
| V3, masks off, CPA order 1 | 1 000 | 2 000 | 5 000 |
| V2, masks on, CPA order 2 | 200 000 | 500 000 | 7 / 16 bytes at 1 000 000 |
| V3, masks on, CPA order 2 | 150 000 | 700 000 | 9 / 16 bytes at 1 000 000 |
| V3, masks on, CPA order 1 | 0 / 16 bytes at 1 000 000 | | |

![Second-order CPA, register model](figures/m8_second_order.png)

Without noise, masking costs the attacker about 150 times more traces. With
noise, the gap grows quickly: from σ = 0 to σ = 16 the first-order attack
needs 5 times more traces, the second-order one more than 7 times and is
not done at a million. This is why masking only works together with noise.
The algorithmic noise of the 15 other bytes is already there at σ = 0. V2
and V3 behave the same: the attack only sees the state register, which is
identical in both.

### Cost (Quartus, 5 seeds)

| | V0 | V1, D = 15 | V2 | V3 |
|---|---|---|---|---|
| Logic elements | 4 890 | 5 761 | 9 767 | 9 642 |
| Registers | 262 | 658 | 391 | 2 314 |
| Fmax, mean ± std (MHz) | 105.7 ± 2.7 | 101.1 ± 1.0 | 47.2 ± 0.2 | 110.7 ± 3.2 |
| Latency (cycles) | 11 | 27 | 11 | 61 |
| Throughput (Mbit/s) | 1 230 | 479 | 549 | 232 |
| Random bits per block | 0 | 260 | 3 968 | 5 888 |

I expected V3 to be bigger than V2, and it is not. The logic is about the
same and the five banks add 1 920 flip-flops, which the Cyclone IV logic
elements already have next to their LUTs. The pipeline also cuts the
critical path to one GF(2^4) product, so the clock goes back to V0's level.
The real price is latency: 61 cycles per block instead of 11. That gives
2.4 times less throughput than V2, plus 48 % more randomness. Several blocks
could run through the pipeline at once to win the throughput back. I did
not do it here.

### Limits

- The gate-level result is for one S-box, one netlist (fitter seed 1),
  slow corner, every toggle counted as 1, no measurement noise. A clean
  first-order t-test at 40 000 traces says the leak, if any, is much
  smaller than V2's. It does not say there is none.
- The probe test covers single glitch-extended probes on one S-box. It
  does not cover transitions (a wire going from one masked value to
  another) or the linear layers between S-boxes.
- My second-order model of the output-register transition did not find
  the key (rank 187 on the 9 822 traces whose two predecessors were random).
  The `d` model above did.
- The key schedule is still not masked, as in V2.

## Run it yourself

```bash
pip install -r requirements.txt
python -m pytest                         # Python reference model
python scripts/run_hdl_tests.py          # VHDL testbenches (needs GHDL)
python scripts/run_hdl_tests.py --inject-fault   # must report a detected fault
python syn/run_synthesis.py              # Quartus, 5 seeds (needs Quartus Lite)
python scripts/m2_first_attack.py        # GHDL traces + CPA + figures (needs GHDL)
python scripts/m3_attack_metrics.py      # SR, GE, N90 vs noise, TVLA (~15 min)
python scripts/m4_real_traces.py         # downloads 116 MB from Zenodo, ~70 min the first time
python syn/run_synthesis.py --top aes128_core_v1 --generic MAX_DUMMY=15   # also 0, 3, 7
python scripts/m5_dummy_rounds.py        # V1: GHDL pools, attacks, TVLA (~45 min)
python scripts/m6_glitch_traces.py       # Quartus netlist + Questa gate-level sim (~3 h 10 min)
python syn/run_synthesis.py --top aes128_core_v2
python scripts/m7_masking.py             # V2: register model, core and S-box at gate level
python scripts/m7_masking.py --parts register   # register model only (~6 min)
python syn/run_synthesis.py --top aes128_core_v3
python scripts/m8_dom.py                # V3: probes, register model, DOM S-box at gate level (~1 h)
python scripts/m8_dom.py --parts probes,register,attack   # no Questa (~25 min)
python scripts/m9_summary.py            # overview figure from the result files (seconds)
```

GHDL is found on `PATH` or through the `GHDL` environment variable, Quartus
through `QUARTUS_ROOTDIR`, Questa through `QUESTA_BIN` (the `win64` folder
of Questa Altera Starter). The gate-level run resumes from its cached
chunks if it is interrupted. CI runs the pytest suite and the GHDL
testbenches, not the Quartus and Questa steps.

## Repository layout

```text
rtl/       VHDL: aes_pkg.vhd (round functions, S-box), aes128_core.vhd (V0),
           aes128_core_v1.vhd (V1, random dummy rounds), aes128_core_v2.vhd (V2,
           masked), masked_sbox.vhd + trichina_gf16.vhd + aes_masked_pkg.vhd,
           masked_sbox_reg.vhd (one masked S-box between registers),
           aes128_core_v3.vhd (V3, DOM), dom_sbox.vhd, dom_sbox_reg.vhd
tb/        self-checking testbenches, register dump for the traces,
           gate-level benches for the post-fit netlists (tb_gate_traces*,
           tb_gate_sbox, tb_gate_dom_sbox)
sca/       Python: reference model (aes_ref), leakage model (leakage), CPA (cpa),
           metrics (SR, GE, N90, TVLA), repeated experiments (evaluation),
           REASSURE loader (reassure), two-byte CPA (pairwise),
           dummy-round schedules and V1 register model (dummy_rounds),
           VCD toggle counter for gate-level traces (glitch_traces),
           bit-exact model of the masked core (masking), DOM core and
           glitch-extended probe test (dom)
tests/     pytest
scripts/   vector generation, testbench runner, experiments
syn/       Quartus scripts (synthesis, netlist + SDF export) and timing constraints
results/   measured numbers (CSV, JSON), produced by the scripts
figures/   figures, produced by the scripts
```

## References

- NIST FIPS-197, *Advanced Encryption Standard (AES)*, 2001 (updated 2023).
- NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation*, 2001, appendix F.1.1.
- E. Brier, C. Clavier, F. Olivier, *Correlation Power Analysis with a Leakage Model*, CHES 2004.
- S. Mangard, E. Oswald, T. Popp, *Power Analysis Attacks*, Springer, 2007.
- S. Mangard, *Hardware Countermeasures against DPA – A Statistical Analysis of Their Effectiveness*, CT-RSA 2004.
- F.-X. Standaert, T. Malkin, M. Yung, *A Unified Framework for the Analysis of Side-Channel Key Recovery Attacks*, EUROCRYPT 2009.
- G. Goodwill, B. Jun, J. Jaffe, P. Rohatgi, *A testing methodology for side-channel resistance validation*, NIST NIAT 2011.
- T. Schneider, A. Moradi, *Leakage Assessment Methodology*, CHES 2015.
- E. Trichina, *Combinational Logic Design for AES SubByte Transformation on Masked Data*, IACR ePrint 2003/236.
- D. Canright, *A Very Compact S-Box for AES*, CHES 2005.
- S. Mangard, N. Pramstaller, E. Oswald, *Successfully Attacking Masked AES Hardware Implementations*, CHES 2005.
- H. Groß, S. Mangard, T. Korak, *Domain-Oriented Masking: Compact Masked Hardware Implementations with Arbitrary Protection Order*, ACM TIS 2016, IACR ePrint 2016/486.
- S. Faust, V. Grosso, S. Merino Del Pozo, C. Paglialonga, F.-X. Standaert, *Composable Masking Schemes in the Presence of Physical Defaults & the Robust Probing Model*, TCHES 2018(3).
- D. Bellizia, *REASSURE (H2020 731591) AES-128 32-bit FPGA dataset*, UCLouvain, Zenodo, doi:10.5281/zenodo.2541682, CC BY 4.0.

## License

MIT, see [LICENSE](LICENSE). Test vectors come from public NIST documents.
The REASSURE traces are CC BY 4.0 and are downloaded, not redistributed.
