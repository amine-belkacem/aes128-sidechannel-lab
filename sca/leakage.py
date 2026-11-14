"""Register-level leakage model (model M1) built from the GHDL register dump.

The idea: in CMOS, a register mainly draws current when its bits flip. On a
clock edge where the state register goes from value A to value B, the
dynamic power is roughly proportional to the number of flipped bits, the
Hamming distance HD(A, B) = HW(A xor B). One clock edge gives one sample, so
an encryption gives a trace of 11 samples:

    sample 0      load edge   (previous register content -> plaintext ^ key)
    sample k      round k     (r_{k-1} -> r_k), k = 1..10

This model knows nothing about glitches in the combinational logic: that is
the whole point of model M2 in milestone 6.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np

from sca import aes_ref

BLOCK_BYTES = aes_ref.BLOCK_BYTES
RECORDED_VALUES = 12          # r_before, r_0 .. r_10
SAMPLES_PER_TRACE = RECORDED_VALUES - 1
LAST_ROUND_SAMPLE = SAMPLES_PER_TRACE - 1

# Hamming weight of every byte value, used as a lookup table
HW8 = np.array([bin(v).count("1") for v in range(256)], dtype=np.uint8)


@dataclass
class RegisterDump:
    plaintexts: np.ndarray    # (N, 16) uint8
    registers: np.ndarray     # (N, 12, 16) uint8: r_before, r_0 .. r_10

    @property
    def ciphertexts(self) -> np.ndarray:
        return self.registers[:, -1, :]

    def __len__(self) -> int:
        return self.plaintexts.shape[0]


def write_trace_inputs(path: Path, key: bytes, plaintexts: np.ndarray) -> None:
    """Input file of tb_trace_dump: the key, then one plaintext per line."""
    if len(key) != BLOCK_BYTES:
        raise ValueError("key must be 16 bytes")
    if plaintexts.ndim != 2 or plaintexts.shape[1] != BLOCK_BYTES:
        raise ValueError("plaintexts must have shape (N, 16)")
    with Path(path).open("w", encoding="ascii") as out:
        out.write(key.hex() + "\n")
        for row in plaintexts.astype(np.uint8):
            out.write(row.tobytes().hex() + "\n")


def read_register_dump(path: Path) -> RegisterDump:
    """Parse the file written by tb_trace_dump (13 hex words per line)."""
    rows = []
    with Path(path).open("r", encoding="ascii") as f:
        for line_no, line in enumerate(f, start=1):
            words = line.split()
            if len(words) != 1 + RECORDED_VALUES:
                raise ValueError(f"{path}:{line_no}: expected {1 + RECORDED_VALUES} words, "
                                 f"got {len(words)}")
            rows.append(bytes.fromhex("".join(words)))
    if not rows:
        raise ValueError(f"{path} is empty")
    data = np.frombuffer(b"".join(rows), dtype=np.uint8).reshape(len(rows), 1 + RECORDED_VALUES,
                                                                 BLOCK_BYTES)
    return RegisterDump(plaintexts=data[:, 0, :].copy(), registers=data[:, 1:, :].copy())


def model_registers(plaintexts: np.ndarray, key: bytes) -> np.ndarray:
    """What the register *should* hold, from the Python model alone.

    Same layout as RegisterDump.registers. Encryptions run back to back after
    a reset, so r_before is zero for the first block and the previous
    ciphertext afterwards, exactly like tb_trace_dump. Used by the unit tests
    to build synthetic traces without any HDL simulation.
    """
    key_list = list(key)
    out = np.zeros((plaintexts.shape[0], RECORDED_VALUES, BLOCK_BYTES), dtype=np.uint8)
    previous = np.zeros(BLOCK_BYTES, dtype=np.uint8)
    for i, pt in enumerate(plaintexts):
        states = np.array(aes_ref.register_states(list(pt), key_list), dtype=np.uint8)
        out[i, 0] = previous
        out[i, 1:] = states
        previous = states[-1]
    return out


def verify_against_model(dump: RegisterDump, key: bytes) -> None:
    """Check every recorded register value against the Python reference model.

    Raises AssertionError with an ECHEC message on the first mismatch. If this
    passes, the traces are built from exactly the values the hardware held.
    """
    key_list = list(key)
    previous = None
    for i in range(len(dump)):
        expected = np.array(aes_ref.register_states(list(dump.plaintexts[i]), key_list),
                            dtype=np.uint8)
        obtained = dump.registers[i, 1:, :]
        if not np.array_equal(obtained, expected):
            bad = int(np.argmax(~np.all(obtained == expected, axis=1)))
            raise AssertionError(
                f"ECHEC trace {i}, r_{bad}: obtenu {obtained[bad].tobytes().hex()}, "
                f"attendu {expected[bad].tobytes().hex()}")
        if previous is not None and not np.array_equal(dump.registers[i, 0], previous):
            raise AssertionError(
                f"ECHEC trace {i}, r_before: obtenu {dump.registers[i, 0].tobytes().hex()}, "
                f"attendu {previous.tobytes().hex()} (previous ciphertext)")
        previous = expected[-1]


def hamming_distance_traces(registers: np.ndarray) -> np.ndarray:
    """(N, 12, 16) register values -> (N, 11) Hamming distances, one per edge."""
    if registers.ndim != 3 or registers.shape[1:] != (RECORDED_VALUES, BLOCK_BYTES):
        raise ValueError(f"registers must have shape (N, {RECORDED_VALUES}, {BLOCK_BYTES})")
    flips = registers[:, 1:, :] ^ registers[:, :-1, :]
    return HW8[flips].sum(axis=2, dtype=np.int32)


def add_gaussian_noise(traces: np.ndarray, sigma: float, rng: np.random.Generator) -> np.ndarray:
    """Add white Gaussian noise of standard deviation `sigma` (in bit flips).

    The simulated traces are noise-free, which no real measurement is.
    Sweeping sigma is how I control the signal-to-noise ratio.
    """
    if sigma < 0:
        raise ValueError("sigma must be >= 0")
    noisy = traces.astype(np.float64)
    if sigma > 0:
        noisy += rng.normal(0.0, sigma, size=traces.shape)
    return noisy
