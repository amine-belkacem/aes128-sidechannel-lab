"""Loader for the REASSURE "AES-128 32bit FPGA" dataset (real measurements).

Source: D. Bellizia, UCLouvain Crypto Group, H2020 project 731591 REASSURE,
Zenodo, doi:10.5281/zenodo.2541682, licence CC BY 4.0. Sakura-G board,
Xilinx Spartan-6 LX75, iterative AES-128 with a 32-bit datapath (4 S-boxes,
8 clock cycles per round), current probe, 125 MS/s, clock at 4 MHz.

The traces are NOT stored in this repository: scripts/m4_real_traces.py
downloads them from Zenodo and checks their MD5.

Two things I found while reading the files, both documented in the README:
  * the files are MATLAB 5 MAT-files, not HDF5 as the dataset notice says,
    so scipy.io.loadmat reads them (h5py does not);
  * the key stored in the files ends in ...0e0f10, while the notice prints
    ...0f a0. The stored key reproduces all ciphertexts, the printed one
    none, so the notice has a typo. `load_file` checks this every time.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np

SAMPLES_PER_TRACE = 2500
BLOCK_BYTES = 16


@dataclass
class RealTraces:
    traces: np.ndarray       # (N, 2500) int16, raw oscilloscope samples
    plaintexts: np.ndarray   # (N, 16) uint8
    ciphertexts: np.ndarray  # (N, 16) uint8
    key: bytes               # fixed 16-byte key

    def __len__(self) -> int:
        return self.traces.shape[0]


def _encrypt_ecb(key: bytes, blocks: np.ndarray) -> np.ndarray:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    out = enc.update(np.ascontiguousarray(blocks, dtype=np.uint8).tobytes()) + enc.finalize()
    return np.frombuffer(out, dtype=np.uint8).reshape(-1, BLOCK_BYTES)


def load_file(path: Path, check_ciphertexts: bool = True) -> RealTraces:
    """Read one REASSURE .mat file and validate it.

    Raises ValueError if the structure is not the documented one, or if a
    ciphertext does not match AES(key, plaintext): the attack must never run
    on data whose labels are wrong.
    """
    import scipy.io as sio

    mat = sio.loadmat(str(path))
    if "data" not in mat:
        raise ValueError(f"{path}: no 'data' structure")
    data = mat["data"][0, 0]
    for field in ("traces", "pt", "ct", "key"):
        if field not in data.dtype.names:
            raise ValueError(f"{path}: missing field '{field}'")

    traces = np.asarray(data["traces"])
    pt = np.asarray(data["pt"], dtype=np.uint8)
    ct = np.asarray(data["ct"], dtype=np.uint8)
    key = bytes(np.asarray(data["key"], dtype=np.uint8).ravel())

    n = traces.shape[0]
    if traces.ndim != 2 or pt.shape != (n, BLOCK_BYTES) or ct.shape != (n, BLOCK_BYTES):
        raise ValueError(f"{path}: inconsistent shapes {traces.shape}, {pt.shape}, {ct.shape}")
    if len(key) != BLOCK_BYTES:
        raise ValueError(f"{path}: key has {len(key)} bytes")

    if check_ciphertexts:
        bad = np.flatnonzero(~np.all(_encrypt_ecb(key, pt) == ct, axis=1))
        if bad.size:
            raise ValueError(f"{path}: ECHEC {bad.size} ciphertexts do not match AES(key, pt), "
                             f"first at row {bad[0]}")
    return RealTraces(traces=traces, plaintexts=pt, ciphertexts=ct, key=key)


def load_files(paths) -> RealTraces:
    """Concatenate several files; they must share the same key."""
    parts = [load_file(p) for p in paths]
    if not parts:
        raise ValueError("no file given")
    keys = {p.key for p in parts}
    if len(keys) != 1:
        raise ValueError("the files do not share the same key")
    return RealTraces(traces=np.concatenate([p.traces for p in parts]),
                      plaintexts=np.concatenate([p.plaintexts for p in parts]),
                      ciphertexts=np.concatenate([p.ciphertexts for p in parts]),
                      key=parts[0].key)
