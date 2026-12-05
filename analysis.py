#!/usr/bin/env python3
"""
QUASAR -- analytical models used in the paper.

  (1) transaction weight / throughput for PQ authorisation paths,
  (2) worst-case block-validation time from measured verification latency,
  (3) in-flight (mempool) attack success probability vs key-recovery time,
  (4) depth-limited Grover cost against Bitcoin's hash commitments,
  (5) SA-CDR registry state bound and migration-duration estimates.

All outputs go to results/*.csv and are reproduced in the paper's tables.
Author: Liviu Ionut Epure <liviu@qorechain.io>
"""
import csv
import math
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
W_MAX = 4_000_000          # consensus block weight limit (BIP-141)
T_BLOCK = 600.0            # target inter-block time (s)


def cs(n):                 # CompactSize length
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5


def push_len(n):           # script push opcode overhead
    return 1 if n < 0x4C else 2 if n <= 0xFF else 3


# --------------------------------------------------------------------------
# (1) weights
# --------------------------------------------------------------------------
# name -> (pk_bytes, sig_bytes, source tag)
SCHEMES = {
    "FN-DSA-512":            (897, 666, "Falcon R3 spec; FIPS 206 unpublished"),
    "ML-DSA-44":             (1312, 2420, "FIPS 204"),
    "ML-DSA-65":             (1952, 3309, "FIPS 204"),
    "SLH-DSA-SHA2-128s":     (32, 7856, "FIPS 205"),
    "SLH-DSA-128-24":        (32, 3856, "NIST SP 800-230 ipd"),
    "KN-hbs-2^40":           (32, 4036, "Kudinov-Nick ePrint 2025/2203"),
    "KN-hbs-2^20":           (32, 3128, "Kudinov-Nick ePrint 2025/2203"),
    "SHRINCS-stateful":      (48, 548, "SHRINCS draft BIP 2026-08-26"),
    "SHRINCS-stateless":     (48, 5777, "SHRINCS draft BIP 2026-08-26"),
}

BASE_1IN_2OUT = 4 + 1 + 41 + 1 + 2 * (8 + 1 + 34) + 4      # = 137 bytes


def w_p2tr_keypath():
    return 4 * BASE_1IN_2OUT + 2 + (1 + 1 + 64)


def w_p2wpkh():
    # 1-in (P2WPKH, 72-byte DER sig) 2-out (P2WPKH 31-byte outputs)
    base = 4 + 1 + 41 + 1 + 2 * (8 + 1 + 22) + 4
    return 4 * base + 2 + (1 + 1 + 72 + 1 + 33)


def pq_leaf_witness(pk, sig, depth=1, hybrid=False, discount=1.0):
    """Witness bytes for a P2MR script-path spend of <alg||pk> OP_CHECKSIGPQ.
    `discount` = kappa >= 1 divides the signature bytes' weight (optional Q4)."""
    script = push_len(pk + 1) + pk + 1 + 1
    items = 2 + (1 if hybrid else 0)
    if hybrid:
        script += 1 + 32 + 1
    control = 1 + 32 * depth
    w = 1 + cs(sig) + sig / discount + cs(script) + script + cs(control) + control
    if hybrid:
        w += 1 + 64
    return w


def w_p2mr(pk, sig, **kw):
    return 4 * BASE_1IN_2OUT + 2 + pq_leaf_witness(pk, sig, **kw)


def weights_table():
    ref = w_p2tr_keypath()
    rows = [("P2TR key path (Schnorr)", 32, 64, ref), ("P2WPKH (ECDSA)", 33, 72, w_p2wpkh())]
    for name, (pk, sig, _) in SCHEMES.items():
        rows.append((f"P2MR+{name}", pk, sig, w_p2mr(pk, sig)))
    rows.append(("P2MR+ML-DSA-44 hybrid(+Schnorr)", 1312, 2420, w_p2mr(1312, 2420, hybrid=True)))
    rows.append(("P2MR+ML-DSA-44, kappa=4", 1312, 2420, w_p2mr(1312, 2420, discount=4)))
    rows.append(("P2MR+SLH-DSA-128s, kappa=4", 32, 7856, w_p2mr(32, 7856, discount=4)))
    out = []
    for name, pk, sig, w in rows:
        tps = W_MAX / (w * T_BLOCK)
        out.append([name, pk, sig, round(w), f"{w / 4:.1f}", f"{w / ref:.2f}",
                    int(W_MAX // w), f"{tps:.2f}", f"{100 * ref / w:.1f}"])
    write("weights.csv", ["output/auth", "pk_B", "sig_B", "weight_WU", "vbytes",
                          "x_vs_P2TR", "tx_per_block", "tx_per_s", "pct_of_P2TR_tps"], out)
    return out


# --------------------------------------------------------------------------
# (2) worst-case validation time (measured verify latency, bench_verify.py)
# --------------------------------------------------------------------------
def validation_table():
    bench = {}
    with open(os.path.join(OUT, "verify_bench.csv")) as f:
        for r in csv.DictReader(f):
            bench[r["scheme"]] = r
    rows = []
    # Schnorr in tapscript: one check per 50 WU of budget (BIP-342)
    t = float(bench["Schnorr-BIP340"]["verify_us_median"])
    n = W_MAX // 50
    rows.append(["Schnorr-BIP340 (tapscript, budget-bound)", n, f"{t:.1f}", f"{n * t / 1e6:.3f}"])
    for s in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
              "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s"]:
        sig = int(bench[s]["sig_bytes"])
        t = float(bench[s]["verify_us_median"])
        n = W_MAX // sig                 # every check consumes >= |sig| witness bytes
        rows.append([s + " (size-bound)", n, f"{t:.1f}", f"{n * t / 1e6:.3f}"])
    write("validation.csv", ["scheme", "max_checks_per_block", "verify_us", "worst_block_s"], rows)
    return rows


# --------------------------------------------------------------------------
# (3) in-flight attack: P[key recovered before the spend is buried]
# --------------------------------------------------------------------------
def p_inflight(tau_s, k=1, lam=1 / T_BLOCK):
    """Blocks ~ Poisson(lam). The honest spend confirms at the k-th block after
    broadcast (k=1: next block). The adversary wins iff its key recovery time
    tau is shorter than the Erlang(k, lam) confirmation time (it can then
    RBF-replace). Returns P[T_k > tau] = sum_{j<k} e^{-lam tau}(lam tau)^j/j!."""
    x = lam * tau_s
    return sum(math.exp(-x) * x ** j / math.factorial(j) for j in range(k))


def inflight_table():
    rows = []
    for minutes in [1, 2, 5, 9, 10, 15, 20, 23, 30, 45, 60, 90, 120]:
        tau = minutes * 60
        rows.append([minutes] + [f"{p_inflight(tau, k):.4f}" for k in (1, 2, 3, 6)])
    write("inflight.csv", ["tau_min", "k1", "k2", "k3", "k6"], rows)
    return rows


# --------------------------------------------------------------------------
# (4) depth-limited Grover against hash commitments
# --------------------------------------------------------------------------
def grover_table():
    """Preimage search on an n-bit target with total depth budget D (in
    Grover iterations): split the space over M = 2^n / D^2 machines, each
    running D iterations ~ (pi/4) sqrt(2^n / M). Total work M*D = 2^n / D."""
    rows = []
    for label, n in [("HASH160 (P2PKH/P2WPKH)", 160), ("SHA-256 (P2WSH/P2TR leaf)", 256),
                     ("BIP-32 chain code / HMAC-SHA512 half", 256)]:
        for logD in (40, 64, 96):
            logM = max(0, n - 2 * logD)
            logW = n - logD if n - 2 * logD >= 0 else n / 2
            rows.append([label, n, logD, logM, f"{logW:.0f}"])
    write("grover.csv", ["target", "n_bits", "log2_depth", "log2_machines", "log2_total_iter"], rows)
    return rows


# --------------------------------------------------------------------------
# (5) SA-CDR registry bound and migration duration
# --------------------------------------------------------------------------
def registry_and_migration():
    rec_out = 8 + 1 + 1 + 1 + 69                    # value, len, OP_RETURN, push, payload
    rec_w = 4 * rec_out
    per_block = W_MAX // rec_w
    rows = []
    for expiry in (2_016, 8_064, 52_560):
        live = per_block * expiry
        rows.append([expiry, rec_w, per_block, live, f"{live * 68 / 1e9:.1f}"])
    write("registry.csv", ["expiry_blocks", "record_WU", "max_records_per_block",
                           "max_live_records", "max_state_GB(68B/rec)"], rows)

    # migration of N UTXOs, fraction f of block space, average input weight
    mig = []
    for n_utxo in (1.0e8, 1.75e8):
        for in_vb, label in ((68, "P2WPKH-like input"), (148, "P2PKH-like input"),
                             (68 + 40, "SA-CDR rescue input (+evidence, amortised)")):
            vb = n_utxo * (in_vb + 10)              # + amortised output/overhead
            for f in (1.0, 0.5, 0.25):
                blocks = vb / (1e6 * f)
                mig.append([f"{n_utxo:.2e}", label, f, round(blocks), f"{blocks * 600 / 86400:.0f}"])
    write("migration.csv", ["utxos", "input_type", "blockspace_share", "blocks", "days"], mig)
    return rows, mig


def write(name, header, rows):
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


if __name__ == "__main__":
    for fn in (weights_table, validation_table, inflight_table, grover_table):
        print(f"== {fn.__name__}")
        for r in fn():
            print("  ", r)
    reg, mig = registry_and_migration()
    print("== registry"); [print("  ", r) for r in reg]
    print("== migration"); [print("  ", r) for r in mig]
