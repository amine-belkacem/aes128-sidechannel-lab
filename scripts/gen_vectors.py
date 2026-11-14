"""Write the input files of the VHDL testbenches.

* sbox.txt            : 256 lines, S(x) in hex, from the Python model
* random_vectors.txt  : "key plaintext ciphertext" lines; the ciphertext is
                        computed with pyca/cryptography (OpenSSL backend), not
                        with my own model, so the hardware is checked against
                        an independent implementation.

Usage: python scripts/gen_vectors.py OUT_DIR [--count N] [--seed S]
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sca import aes_ref  # noqa: E402

DEFAULT_COUNT = 10_000
DEFAULT_SEED = 2026


def reference_encrypt(key: bytes, plaintext: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def write_sbox(path: Path) -> None:
    path.write_text("".join(f"{value:02x}\n" for value in aes_ref.SBOX), encoding="ascii")


def write_random_vectors(path: Path, count: int, seed: int) -> None:
    rng = random.Random(seed)
    with path.open("w", encoding="ascii") as out:
        for _ in range(count):
            key = rng.randbytes(16)
            plaintext = rng.randbytes(16)
            ciphertext = reference_encrypt(key, plaintext)
            out.write(f"{key.hex()} {plaintext.hex()} {ciphertext.hex()}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()
    if args.count <= 0:
        parser.error("--count must be positive")

    args.out_dir.mkdir(parents=True, exist_ok=True)
    write_sbox(args.out_dir / "sbox.txt")
    write_random_vectors(args.out_dir / "random_vectors.txt", args.count, args.seed)
    print(f"wrote sbox.txt and {args.count} random vectors (seed {args.seed}) to {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
