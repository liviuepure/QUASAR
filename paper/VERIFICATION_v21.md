# Bibliography verification — v2.1 (QUASAR-Shield)

Author: Liviu Ionut Epure <liviu@qorechain.io>

## New bibliography entries in v2.1

None. `refs.bib` is unchanged from v2.0. Its 108 entries were checked in `VERIFICATION.md` (v1) and `VERIFICATION_v2.md` (v2.0).

## Citations used in the new Section 11 (`sections/09b-shield.tex`)

| Key | Used for | Status |
|---|---|---|
| `bip322` | signed messages as an off-chain key-exposure channel | verified in v1; BIP 322, K.-J. Alm and O. Gugger |
| `wuille2026tripwire` | miner-signalled lockdown as a backup trigger (h_lock) | verified in v2.0; P. Wuille, bitcoindev mailing list, June 2026 |

The other references in Section 11 point inside the paper: theorems, rules, tables and scenarios.

## Build checks

- `bibtex main`: no warnings.
- `pdflatex` ×2: no undefined citations or references, and no overfull boxes.

## Claims backed by this repository, not by literature

- Simulation outcomes in Table 22: `results/shield_simulation.csv`, produced by `simulate_shield.py`.
- Encoding sizes (69 B, 90 B, 80 B, 394 B, 573 B): printed by scenarios t10, t18 and t19.
- Reorganisation bounds 2^-57.1, 2^-28.5, 2^-22.0 (Δ = 18) and 2^-176.0 (Δ = 144, α = 0.3): computed in log space from (α/(1−α))^Δ.
- Exposure-index size: illustrative only. N_rev ≈ 10^9 is a stated assumption, not a measurement.
