"""Argon2id calibration helper: python -m lakayshelter.bench"""

import time

from lakayshelter.crypto import derive_key, new_kdf_params


def main() -> float:
    params = new_kdf_params()
    start = time.perf_counter()
    derive_key("benchmark-password", params)
    elapsed = time.perf_counter() - start
    print(f"Argon2id default params: {elapsed:.2f} s")
    print("Target: 0.50–1.50 s")
    return elapsed


if __name__ == "__main__":
    main()
