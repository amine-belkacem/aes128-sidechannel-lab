# aes128-sidechannel-lab

[![tests](https://github.com/amine-belkacem/aes128-sidechannel-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/amine-belkacem/aes128-sidechannel-lab/actions/workflows/tests.yml)

I am building an AES-128 core in VHDL, attacking it with correlation power
analysis (CPA) on simulated power traces, then protecting it and measuring
how much harder the attack becomes. Everything runs in simulation, with no
FPGA board: GHDL and Questa for the traces, Quartus for the cost in logic.

The question I want to answer with my own numbers: **does a countermeasure
that looks secure with a register-level leakage model still hold once the
glitches of the real netlist are taken into account?**

> **Status: milestone 2 of 9.** The unprotected core is verified and
> synthesized, and a CPA on traces simulated from it recovers the full
> 128-bit key. No countermeasure yet.

![Correlation of the 256 guesses for one key byte](figures/m2_correlation_vs_guess.png)

## Roadmap

| Milestone | Content | Status |
|---|---|---|
| M1 | AES-128 core (V0), NIST-verified, CI, Quartus area/Fmax | done |
| M2 | Hamming-distance traces from simulation, CPA recovers the key | done |
| M3 | Success rate, guessing entropy, traces needed vs SNR, TVLA | next |
| M4 | Same attack on a public set of real FPGA traces | |
| M5 | V1: random dummy rounds (hiding) | |
| M6 | Glitch-aware traces from the post-fit Quartus netlist | |
| M7 | V2: naive Boolean masking, register model vs glitch model | |
| M8 | V3: Domain-Oriented Masking, second-order attack | |
| M9 | Consolidation, v1.0 | |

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
| fault injection | `tb_aes_kat` with one expected bit flipped **must fail** | fails as expected |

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
success rate: the proper statistics (success rate and guessing entropy over
100 independent experiments, against SNR) are milestone 3.

| | |
|---|---|
| ![](figures/m2_correlation_vs_traces.png) | ![](figures/m2_correlation_vs_edge.png) |
| The correct guess (teal) leaves the cloud of 255 wrong guesses after about a thousand traces and settles at the predicted value. | Only the round 9 → round 10 edge leaks information about this key byte, as the model says. |

![All 16 bytes](figures/m2_all_bytes.png)

## Run it yourself

```bash
pip install -r requirements.txt
python -m pytest                         # Python reference model
python scripts/run_hdl_tests.py          # VHDL testbenches (needs GHDL)
python scripts/run_hdl_tests.py --inject-fault   # must report a detected fault
python syn/run_synthesis.py              # Quartus, 5 seeds (needs Quartus Lite)
python scripts/m2_first_attack.py        # GHDL traces + CPA + figures (needs GHDL)
```

GHDL is found on `PATH` or through the `GHDL` environment variable, Quartus
through `QUARTUS_ROOTDIR`.

## Repository layout

```text
rtl/       VHDL: aes_pkg.vhd (round functions, S-box), aes128_core.vhd (V0)
tb/        self-checking testbenches, register dump for the traces
sca/       Python: reference model (aes_ref), leakage model (leakage), CPA (cpa)
tests/     pytest
scripts/   vector generation, testbench runner, experiments
syn/       Quartus scripts and timing constraints
results/   measured numbers (CSV, JSON), produced by the scripts
figures/   figures, produced by the scripts
```

## References

- NIST FIPS-197, *Advanced Encryption Standard (AES)*, 2001 (updated 2023).
- NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation*, 2001, appendix F.1.1.
- E. Brier, C. Clavier, F. Olivier, *Correlation Power Analysis with a Leakage Model*, CHES 2004.
- S. Mangard, E. Oswald, T. Popp, *Power Analysis Attacks*, Springer, 2007.

## License

MIT, see [LICENSE](LICENSE). Test vectors come from public NIST documents.
