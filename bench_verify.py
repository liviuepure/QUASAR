#!/usr/bin/env python3
"""
QUASAR -- verification-cost benchmark.

Measures single-signature verification latency for secp256k1 (ECDSA, BIP-340
Schnorr via libsecp256k1/coincurve) and the NIST post-quantum signature
standards available through PQClean bindings (ML-DSA, FIPS 204; SLH-DSA,
FIPS 205). Results are written to results/verify_bench.csv and are used in
the paper to (i) calibrate the per-algorithm validation-weight cost c_alg and
(ii) bound worst-case block-validation time.

Author: Liviu Ionut Epure <liviu@qorechain.io>
"""
import csv
import hashlib
import os
import statistics
import time

from coincurve import PrivateKey, PublicKey, PublicKeyXOnly

import pqcrypto.sign.ml_dsa_44 as mldsa44
import pqcrypto.sign.ml_dsa_65 as mldsa65
import pqcrypto.sign.ml_dsa_87 as mldsa87
import pqcrypto.sign.slh_dsa_sha2_128s as slh128s
import pqcrypto.sign.slh_dsa_sha2_128f as slh128f
import pqcrypto.sign.slh_dsa_sha2_192s as slh192s
import pqcrypto.sign.slh_dsa_sha2_256s as slh256s
import pqcrypto.sign.slh_dsa_shake_128s as slhk128s

MSG = hashlib.sha256(b"QUASAR benchmark sighash").digest()  # 32-byte sighash
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")


def timeit(fn, n, warm=5):
    for _ in range(warm):
        fn()
    samples = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t0)
    return statistics.median(samples) / 1e3, statistics.pstdev(samples) / 1e3


def bench_secp():
    sk = PrivateKey()
    rows = []
    # ECDSA (DER, low-S), 33-byte compressed key
    sig = sk.sign(MSG, hasher=None)
    pk = PublicKey(sk.public_key.format(compressed=True))
    med, sd = timeit(lambda: pk.verify(sig, MSG, hasher=None), 3000)
    rows.append(("ECDSA-secp256k1", 33, len(sig), med, sd))
    # BIP-340 Schnorr, 32-byte x-only key, 64-byte signature
    ssig = sk.sign_schnorr(MSG)
    xpk = PublicKeyXOnly(sk.public_key_xonly.format())
    med, sd = timeit(lambda: xpk.verify(ssig, MSG), 3000)
    rows.append(("Schnorr-BIP340", 32, len(ssig), med, sd))
    return rows


def bench_pq(name, mod, n):
    pk, sk = mod.keygen()
    t0 = time.perf_counter()
    sig = mod.sign(sk, MSG)
    t_sign_ms = (time.perf_counter() - t0) * 1e3
    med, sd = timeit(lambda: mod.verify(pk, MSG, sig), n)
    return (name, len(pk), len(sig), med, sd, t_sign_ms)


def main():
    os.makedirs(OUT, exist_ok=True)
    rows = [r + (float("nan"),) for r in bench_secp()]
    for name, mod, n in [
        ("ML-DSA-44", mldsa44, 2000),
        ("ML-DSA-65", mldsa65, 2000),
        ("ML-DSA-87", mldsa87, 2000),
        ("SLH-DSA-SHA2-128s", slh128s, 300),
        ("SLH-DSA-SHAKE-128s", slhk128s, 200),
        ("SLH-DSA-SHA2-128f", slh128f, 200),
        ("SLH-DSA-SHA2-192s", slh192s, 200),
        ("SLH-DSA-SHA2-256s", slh256s, 200),
    ]:
        rows.append(bench_pq(name, mod, n))
    base = [r for r in rows if r[0] == "Schnorr-BIP340"][0][3]
    path = os.path.join(OUT, "verify_bench.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scheme", "pk_bytes", "sig_bytes", "verify_us_median",
                    "verify_us_sd", "sign_ms_single", "ratio_vs_schnorr",
                    "ns_per_witness_byte"])
        for r in rows:
            name, pkb, sgb, med, sd, sgn = r
            w.writerow([name, pkb, sgb, f"{med:.2f}", f"{sd:.2f}",
                        "" if sgn != sgn else f"{sgn:.1f}",
                        f"{med / base:.2f}", f"{1e3 * med / (pkb + sgb):.1f}"])
    with open(path) as f:
        print(f.read())


if __name__ == "__main__":
    main()
