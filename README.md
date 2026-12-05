# QUASAR — Soft-Fork-Only Post-Quantum Migration for Bitcoin

Artefacts for: L. I. Epure, *QUASAR: A Soft-Fork-Only Post-Quantum Migration Framework for Bitcoin* (preprint v2.1, December 2026).

## Contents

| File | Purpose |
|---|---|
| `paper/main.tex`, `paper/sections/*.tex`, `paper/refs.bib` | LaTeX source of the paper. Build with `pdflatex main && bibtex main && pdflatex main && pdflatex main`. |
| `paper/VERIFICATION.md`, `paper/VERIFICATION_v2.md`, `paper/VERIFICATION_v21.md` | Entry-by-entry checks of the bibliography against primary sources (v1, v2.0, v2.1). |
| `quasar_ref.py` | Executable specification of the consensus rules: Q0, Q1 (PQ-tapscript `0xC2`, P2MR), Q2 (SA-CDR), Q3 (sunset, canary, policy Π), Q5 (legacy & immutable wallets) and the v2.1 Shield profiles (`shield_params`, `shield_strict_params`, `shield_hidden_params`; exposure index; reveal-burn rule). |
| `test_quasar.py` | 25 adversarial scenarios with an idealised Shor oracle (including Q5: attestations, recovery codes, notarised pre-signed transactions, CLAIM), two differential soft-fork tests (400 + 300 transactions), and the v2.1 Shield checks t23–t25. |
| `simulate_shield.py` | Whole-population simulation: 15 account classes × {Balanced, Strict, Hidden} × {fast, slow owners}, plus a CRQC-before-trigger run; writes `results/shield_simulation.csv`. |
| `bench_verify.py` | Same-machine verification benchmarks: secp256k1 ECDSA/Schnorr, ML-DSA-44/65/87 and SLH-DSA. |
| `analysis.py` | Models for weight and throughput, worst-case validation, in-flight attack probability, depth-limited Grover, registry bound and migration duration. |
| `results/*.csv` | Outputs used in the paper's tables. |

## Requirements

Python 3.11 or later, plus:

```
pip install coincurve pqcrypto
```

`coincurve` provides libsecp256k1. `pqcrypto` provides the PQClean ML-DSA and SLH-DSA implementations.

## Reproducing

```
python3 bench_verify.py   # writes results/verify_bench.csv
python3 analysis.py       # writes the remaining results/*.csv
python3 test_quasar.py    # all 25 scenarios must PASS
python3 simulate_shield.py  # exit code 0 = no theft under Shield-Strict
```

This is a research model, not node software. It simplifies transaction serialisation; see Appendix B of the paper.

## License

Code: Apache License 2.0 (see `LICENSE` and `NOTICE`; redistributions must keep the attribution in `NOTICE`).
Paper (`paper/`): CC BY 4.0.
Citation: see `CITATION.cff`.
