# Bibliography verification, v2 (entries after "% ---------------- Added in v1.1")

Checked on 2026-12-04 against primary sources. Scope: the 21 entries in the v1.1 and v2.0 blocks of `refs.bib` (lines 507-629). No other file was edited.

Statuses:
- VERIFIED: every field present matches the primary source. Some rows also suggest optional fields to add; these are not errors.
- CORRECTED: at least one field is wrong or imprecise. The exact fix is given.
- PARTIAL: some fields could not be confirmed.
- UNVERIFIABLE: the source could not be reached.

## Table

| key | status | source checked | exact correction (field: old -> new) |
|---|---|---|---|
| bip65 | VERIFIED | raw.githubusercontent.com/bitcoin/bips/master/bip-0065.mediawiki (header: Title OP_CHECKLOCKTIMEVERIFY; Authors Peter Todd; Assigned 2014-10-01) | none |
| bip112 | VERIFIED | bip-0112.mediawiki header (Title CHECKSEQUENCEVERIFY; Authors BtcDrak, Mark Friedenbach, Eric Lombrozo, in that order; Assigned 2015-08-10) | none |
| bip322 | VERIFIED | bip-0322.mediawiki header (Title Generic Signed Message Format; Authors Karl-Johan Alm, Oliver Gugger; Assigned 2018-09-10; Status Complete, v2.1.0) | none |
| wandersleb2025preemptive | VERIFIED | groups.google.com/g/bitcoindev/c/oa4nDmlLzN4. Subject: "Pre-emptive commit/reveal for quantum-safe migration (poison-pill)". First post by Leo Wandersleb, 2 Jun 2025. | none. The bib title is a title-cased form of the subject line. |
| shinobi2026recovery | VERIFIED | delvingbitcoin.org/t/2714.json. Title: "Post Quantum Recovery Of Hashed Addresses With No Confiscatory Risk". User shinobi (display name "Shinobi"). Created 2026-07-14T16:55Z. The slug matches the URL. | none. The capitalisation differs from the site only in "Of"/"With". |
| optech2026nov | VERIFIED | bitcoinops.org/en/newsletters/2026/11/06/ (HTTP 200). Page title: "Bitcoin Optech Newsletter #430", dated Nov 6, 2026. | none. Optional: title -> `Bitcoin Optech Newsletter \#430, 6 November 2026` |
| bbbv1997 | VERIFIED | api.crossref.org/works/10.1137/S0097539796300933. Authors Bennett, Bernstein, Brassard, Vazirani, in that order. SICOMP 26(5):1510-1523, Oct 1997. | none |
| aaronsonshi2004 | VERIFIED | Crossref 10.1145/1008731.1008735. Authors Aaronson, Shi. JACM 51(4):595-605, Jul 2004. | none |
| zhandry2015 | VERIFIED | arXiv API 1312.1027 (sole author Mark Zhandry; title matches). Crossref 10.26421/qic15.7-8-2: QIC 15(7&8):557-567, May 2015. | none. Optional: add `doi = {10.26421/QIC15.7-8-2}` |
| chailloux2017 | VERIFIED | Crossref 10.1007/978-3-319-70697-9_8: authors André Chailloux, María Naya-Plasencia, André Schrottenloher; pp. 211-240. Springer book page: ASIACRYPT 2017 Part II = LNCS 10625. | none |
| hosoyamada2021 | VERIFIED | Crossref 10.1007/978-3-030-84242-0_22: Hosoyamada, Sasaki; pp. 616-646. Springer book page: CRYPTO 2021 Part I = LNCS 12825. | none |
| laarhoven2015 | VERIFIED | Crossref 10.1007/s10623-015-0067-5: Laarhoven, Mosca, van de Pol. DCC 77, issue 2-3, pp. 375-400. Online Apr 2015, print Dec 2015. | none. Optional: add `number = {2--3}` |
| hulsing2022sphincs | VERIFIED | Crossref 10.1007/978-3-031-22972-5_1: Hülsing, Kudinov; "Recovering the Tight Security Proof of SPHINCS+"; pp. 3-33. ASIACRYPT 2022 Part IV = LNCS 13794 (Springer book page). | none |
| anthropic2026galactic | CORRECTED | (1) github.com/anthropics/formal-math: root README row `lattices/` and `lattices/README.md`. (2) PDF title pages of all four papers: author line "Anthropic", dated "November 2026". (3) Git history: commit 44431b0, "Add lattices: four papers and their Lean formalization", committed 2026-11-30T20:54Z. (4) Press coverage on 30 Nov / 1 Dec 2026 (Quantum Computing Report, BetaNews, MIT Tech Review). | **howpublished URL**: `https://github.com/anthropics/formal-math` -> `https://github.com/anthropics/formal-math/tree/main/lattices`. The papers are under `lattices/papers/`; the repo root holds unrelated projects. Title, author ({Anthropic}), year and month are correct. The exact main title is "Galactic quasi-polynomial quantum algorithms for integral and module lattices". The repo READMEs say the results were "discovered by an internal research Claude model". The paper title pages show "Anthropic". Companion titles are listed below. |
| hawk2026keyrecovery | CORRECTED | (1) pqc-forum thread 2r2u6SbHun4. Subject "HAWK-n Key Recovery Reduces to SVP in Dimension n/2 + 1", opened by Steve Weis on 28 Jul 2026. His post names no co-authors and links the paper. (2) The paper PDF at anthropic.com/document/hawk_key_recovery.pdf: author line "Zygimantas Straznickas and Stephen A. Weis, Anthropic". (3) anthropic.com/news/discovering-cryptographic-weaknesses (Frontier Red Team, 28 Jul 2026). | **author**: `Steve Weis and others` -> `Zygimantas Straznickas and Stephen A. Weis` (the paper's author list; preferred). If the entry is meant to cite only the forum post, use `Steve Weis` and drop "and others". Recommended **howpublished**: `\url{https://anthropic.com/document/hawk_key_recovery.pdf}; announced on NIST pqc-forum, 28 July 2026, \url{https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2r2u6SbHun4}`. The title, year and month (jul) are correct. |
| simon2026dcp | VERIFIED | eprint.iacr.org/2026/1591: author Daniel R. Simon; exact title matches. Received 2026-08-03; last of 7 revisions 2026-11-03. | none (see the citation-context note below) |
| gupte2026nogo | VERIFIED | eprint.iacr.org/2026/1693: authors Aparna Gupte, Seyoon Ragavan, Mark Zhandry, in that order. Title "The ePrint:2026/1591 Quantum Algorithm Does Not Solve DCP". Received 2026-08-15, revised 2026-09-01. | none |
| chen2024lattice | VERIFIED | eprint.iacr.org/2024/555: Yilei Chen, "Quantum Algorithms for Lattice Problems". Received 2024-04-10, revised 2024-04-19. The page note reads: "Update on April 18: Step 9 of the algorithm contains a bug, which I don't know how to fix. See Section 3.5.9 (Page 37) ... I sincerely thank Hongxun Wu and (independently) Thomas Vidick for finding the bug today. Now the claim of showing a polynomial time quantum algorithm for solving LWE with polynomial modulus-noise ratios does not hold." | none. The bug acknowledgement is confirmed as the author's own, dated 18 April 2024. Optional, more precise note: `...; on 18 April 2024 the author acknowledged a bug in Step 9 of the algorithm, so the claimed result does not hold` |
| sattath2020mining | VERIFIED | Crossref 10.1007/s10207-020-00493-9: Or Sattath, "On the insecurity of quantum Bitcoin mining", IJIS 19, issue 3, pp. 291-302. Online Mar 2020, print Jun 2020. | none. Optional: add `number = {3}` |
| bip324 | VERIFIED | bip-0324.mediawiki header. Title "Version 2 P2P Encrypted Transport Protocol". Authors, in order: Dhruv Mehta, Tim Ruffing, Jonas Schnelli, Pieter Wuille. Assigned 2019-03-08. | none |
| cointelegraph2026blockstream | CORRECTED | The cointelegraph.com article, read through its JSON-LD and byline. Headline "Blockstream researcher expects quantum-safe Bitcoin proposal in 2027". datePublished 2026-12-01T11:51Z. Author Helen Partz (staff writer), edited by Yohan Yun. The researcher quoted is Jonas Nick. | **author**: `{Cointelegraph}` -> `Helen Partz`. Recommended **howpublished**: `Cointelegraph, 1 December 2026, \url{https://cointelegraph.com/news/bitcoin-quantum-safe-proposal-2027-blockstream}`. The title, year and month (dec) are correct. |

## Counts

- VERIFIED: 18
- CORRECTED: 3 (anthropic2026galactic, hawk2026keyrecovery, cointelegraph2026blockstream)
- PARTIAL: 0
- UNVERIFIABLE: 0

## Replacement BibTeX for the corrected entries

```bibtex
@misc{anthropic2026galactic,
  author = {{Anthropic}},
  title  = {Galactic Quasi-Polynomial Quantum Algorithms for Integral and Module Lattices (and three companion papers)},
  year   = {2026}, month = nov,
  howpublished = {Released 30 November 2026, with a Lean~4 formalisation; \url{https://github.com/anthropics/formal-math/tree/main/lattices}}
}
@misc{hawk2026keyrecovery,
  author = {Zygimantas Straznickas and Stephen A. Weis},
  title  = {{HAWK}-n Key Recovery Reduces to {SVP} in Dimension n/2 + 1},
  year   = {2026}, month = jul,
  howpublished = {Anthropic, \url{https://anthropic.com/document/hawk_key_recovery.pdf}; announced on the NIST pqc-forum, 28 July 2026, \url{https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2r2u6SbHun4}}
}
@misc{cointelegraph2026blockstream,
  author = {Helen Partz},
  title  = {Blockstream Researcher Expects Quantum-Safe {Bitcoin} Proposal in 2027},
  year   = {2026}, month = dec,
  howpublished = {Cointelegraph, 1 December 2026, \url{https://cointelegraph.com/news/bitcoin-quantum-safe-proposal-2027-blockstream}}
}
```

Exact titles of the three companion papers in `formal-math/lattices/papers/`, all with author line "Anthropic, November 2026". Add these if the paper should name them:
1. `01-quasi-polynomial-quantum-algorithms.pdf`: "Galactic quasi-polynomial quantum algorithms for integral and module lattices" (283 pp.)
2. `02-search-svp-to-sis-and-lwe.pdf`: "Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE and GapSVP" (114 pp.)
3. `03-converse-of-the-dual-attack.pdf`: "A converse of the dual attack, and a quantum equivalence of SIVP and LWE at small noise rates" (95 pp.)
4. `04-pke-from-gapsvp-classical.pdf`: "Public-key encryption from GapSVP within Õ(n), classically: an adaptive reduction to decision LWE in dimension kn with exponential modulus" (49 pp.)

## Citation-context notes (outside the metadata check, for the author)

- `sections/09a-reanalysis.tex:40` says "claimed polynomial algorithm for LWE refuted~\cite{simon2026dcp,gupte2026nogo}". The ePrint page for 2026/1591 (last revised 2026-11-03) carries author notes from Oct 7 and Nov 3, 2026. They say the preprint "has been updated with a note addressing the claims in" 2026/1693. Simon therefore disputes the refutation. Wording such as "disputed" or "claimed refutation" would be more accurate than "refuted".
- `sections/09a-reanalysis.tex:92` says "Blockstream researchers expect a hash-based proposal". The article quotes one researcher, Jonas Nick, who expects a proposal in 2027 built on SHRINCS+. The article describes SHRINCS as hash-based. The substance is supported, but "researcher" (singular) would be more precise.
- `sections/09a-reanalysis.tex:51` says the lattice algorithm was published on 30 November 2026. The git commit date (2026-11-30T20:54Z) and the press coverage support this.
