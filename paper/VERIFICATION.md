# Bibliography verification report: `refs.bib`

Checked on 2026-11-17 by an independent reviewer. `refs.bib` itself was not edited.

Each of the 87 entries was compared against its primary source: the arXiv abs page or PDF, the IACR ePrint landing page (and PDF where the site allowed it), Crossref metadata for the DOI, the BIP header in `raw.githubusercontent.com/bitcoin/bips/master`, the Google Groups bitcoindev thread, the gnusha.org archive, the Delving Bitcoin or ethresear.ch Discourse JSON, the NIST CSRC page, rfc-editor.org, or the publisher, vendor or blog page.

**Status key**
- **VERIFIED**: authors, title, year, venue and identifier all match the source. Some VERIFIED rows also list optional additions, marked *(optional)*.
- **CORRECTED**: at least one field is wrong or missing, and the row gives the exact change.
- **PARTIAL**: only part of the entry could be confirmed.
- **UNVERIFIABLE**: the source could not be reached by any route.

**Totals:** 73 VERIFIED, 14 CORRECTED, 0 PARTIAL, 0 UNVERIFIABLE.

| key | status | what was checked (source) | exact correction needed (field: old -> new) |
|---|---|---|---|
| nakamoto2008 | VERIFIED | bitcoin.org/bitcoin.pdf (standard reference) | none |
| shor1997 | VERIFIED | Crossref 10.1137/S0097539795293172: SICOMP 26(5):1484–1509, 1997 | none |
| grover1996 | VERIFIED | Crossref 10.1145/237814.237866: STOC '96, pp. 212–219 | none |
| zalka1999 | VERIFIED | Crossref 10.1103/PhysRevA.60.2746: PRA 60(4):2746–2751 | none |
| bht1998 | VERIFIED | Crossref 10.1007/BFb0054319 and Springer chapter page: LATIN'98, LNCS 1380, pp. 163–169 | none |
| boneh2011qrom | VERIFIED | Crossref 10.1007/978-3-642-25385-0_3 and Springer: ASIACRYPT 2011, LNCS 7073, pp. 41–69; 6 authors in order | none |
| garay2015backbone | VERIFIED | Crossref 10.1007/978-3-662-46803-6_10 and Springer: EUROCRYPT 2015, LNCS 9057, pp. 281–310 | none |
| bonneau2015sok | VERIFIED | Crossref 10.1109/SP.2015.14: IEEE S&P 2015, pp. 104–121; 6 authors in order | none |
| zamyatin2019velvet | CORRECTED | Crossref 10.1007/978-3-662-58820-8_3 (pp. 31–42, 2019); Springer book page gives LNCS 10958, eds. Zohar et al. | volume: (missing) -> `10958` |
| proos2003 | VERIFIED | arXiv quant-ph/0301141 (journal ref QIC 3(4):317–344); Crossref 10.26421/QIC3.4-3 | *(optional)* add `doi = {10.26421/QIC3.4-3}` |
| roetteler2017 | VERIFIED | arXiv 1706.06752: title and 4 authors match, comments say "ASIACRYPT 2017"; Crossref 10.1007/978-3-319-70697-9_9 | *(optional)* published version: ASIACRYPT 2017, LNCS 10625, pp. 241–270, doi 10.1007/978-3-319-70697-9_9 |
| haner2020 | VERIFIED | arXiv 2001.09580 (PQCrypto 2020); Crossref 10.1007/978-3-030-44223-1_23 | *(optional)* published version: PQCrypto 2020, LNCS 12100, pp. 425–444, doi 10.1007/978-3-030-44223-1_23 |
| webber2022 | CORRECTED | Crossref 10.1116/5.0073075; arXiv 2108.12371: authors and title match | volume: (missing) -> `4`; number: (missing) -> `1`; pages: (missing) -> `013801` (article number) |
| litinski2023 | VERIFIED | arXiv 2306.08585 | none |
| gidney2025 | VERIFIED | arXiv 2505.15917 | none |
| babbush2026 | VERIFIED | arXiv 2603.28846 (v1 30 Mar 2026): 9 authors and title exact; Crossref 10.1103/j3xf-bw18: PRX Quantum 7(3), art. 031001, published 21 Aug 2026 | *(optional)* note: `PRX Quantum 7, 031001 (2026)`, or convert to @article |
| chevignard2026 | VERIFIED | ePrint 2026/280: title exact; authors Clémence Chevignard, Pierre-Alain Fouque, André Schrottenloher; "minor revision of an IACR publication in EUROCRYPT 2026" | none |
| cain2026 | VERIFIED | arXiv 2603.28627: 9 authors in the listed order; title "Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits" | none |
| schrottenloher2026 | VERIFIED | arXiv 2606.02235 (1 Jun 2026) | none |
| luo2026 | CORRECTED | arXiv 2607.13816 abs metadata and PDF v3 author line | author: `Jiahui Luo` -> `Jingquan Luo`; `Ziyuan Wang` -> `Ziruo Wang`; `Yuhao Su` -> `Yuexin Su`. Others correct: Han Luo, Ziyi Yang, Xiaoming Sun, Lvzhou Li, Tongyang Li. Title and year are correct |
| haner2026ions | CORRECTED | arXiv 2609.05625 abs metadata and PDF v1 author line (IonQ) | author: `Fabian Tripier` -> `Felix Tripier`; `Jonathan Young` -> `Jacob Young`; `Shahid Alam` -> `Safwan Alam`; `Yannick de Sereville` -> `Yvette de Sereville`; `John Sullivan` -> `Jordan Sullivan`; `Jay Gamble` -> `John Gamble`. Order and title are correct |
| willow2025 | VERIFIED | Crossref 10.1038/s41586-024-08449-y: Nature 638, issue 8052, pp. 920–926 (online 9 Dec 2024, print 27 Feb 2025) | *(optional)* add `number = {8052}` |
| aggarwal2018 | CORRECTED | Crossref 10.5195/ledger.2018.127; Ledger OJS page (vol. 3, 17 Oct 2018); arXiv 1710.10377 | volume: (missing) -> `3` |
| parkspooner2022 | VERIFIED | ePrint 2022/1423 page and PDF | none |
| gri2025 | VERIFIED | globalriskinstitute.org page: "Quantum Threat Timeline Report 2025" by Dr. Michele Mosca and Dr. Marco Piani (evolutionQ Inc.), published 9 March 2026. It is the latest edition; no 2026 report is listed | *(optional)* add `month = mar` |
| nistir8547 | VERIFIED | csrc.nist.gov/pubs/ir/8547/final: final version dated October 2026; authors Moody, Perlner, Regenscheid, Robinson, Cooper; DOI 10.6028/NIST.IR.8547 (2026 in Crossref). The Nov 2024 ipd has DOI 10.6028/NIST.IR.8547.ipd | *(optional)* add `month = oct` |
| milton2025chaincode | VERIFIED | chaincode.com/bitcoin-post-quantum.pdf, page 1: "May 2025 … Dr. Anthony Milton, Dr. Clara Shikhelman" | none |
| projecteleven2026 | CORRECTED | report.projecteleven.com, title "The Quantum Threat to Blockchains — 2026 Report · Project Eleven". Release date 6 May 2026 from press releases (AAP/Cision, The Block). The homepage returns 403 to fetchers and is not the report | howpublished: `\url{https://www.projecteleven.com}` -> `\url{https://report.projecteleven.com/}` |
| coinshares2026 | VERIFIED | coinshares.com article: title exact; "Published on Feb 6th, 2026"; writer "CoinShares" | none |
| presidio2026 | VERIFIED | Presidio PDF page 1: "Bitcoin's Quantum Readiness — Exposure, Mitigations, and Upgrade Paths — Version 1 ▪ April 2026". Corporate author; the only named person is a contact | none |
| fips204 | VERIFIED | Crossref 10.6028/NIST.FIPS.204 (13 Aug 2024) | none |
| fips205 | VERIFIED | Crossref 10.6028/NIST.FIPS.205 (13 Aug 2024) | none |
| sp800208 | VERIFIED | Crossref 10.6028/NIST.SP.800-208 (29 Oct 2020): 6 authors in order | none |
| sp800230 | VERIFIED | csrc.nist.gov/pubs/sp/800/230/ipd: ipd dated 13 Apr 2026; authors Dustin Moody, Quynh Dang; doi.org/10.6028/NIST.SP.800-230.ipd resolves to the NIST PDF. No final version exists yet (/final returns 404) | none |
| nistir8610 | VERIFIED | csrc.nist.gov/pubs/ir/8610/final: title exact, May 2026, DOI 10.6028/NIST.IR.8610. Crossref lists 16 authors, first author Gorjan Alagic | *(optional)* add `month = may`. Full author list if wanted: Alagic, Moody, Bros, Ciadoux, Q. Dang, T. Dang, Kelsey, Lichtinger, Liu, Miller, Peralta, Perlner, Robinson, Silberg, Smith-Tone, Waller (Crossref order) |
| bernstein2019sphincs | VERIFIED | Crossref 10.1145/3319535.3363229: CCS '19, pp. 2129–2146 | none |
| ducas2018dilithium | CORRECTED | doi.org/10.13154/tches.v2018.i1.238-268 returns 301 to 10.46586/tches.v2018.i1.238-268; Crossref has the record only under 10.46586; 7 authors and pp. 238–268 match | doi: `10.13154/tches.v2018.i1.238-268` -> `10.46586/tches.v2018.i1.238-268` (the old DOI still redirects, but 10.46586 is the registered one) |
| falcon2020 | VERIFIED | falcon-sign.info/falcon.pdf: "Specification v1.2 — 01/10/2020"; 10 authors in the listed order | none |
| kudinov2025hbs | VERIFIED | ePrint 2025/2203: Mikhail Kudinov, Jonas Nick; preprint | none |
| kudinov2022sphincsc | CORRECTED | ePrint 2022/778 PDF first page lists Andreas Hülsing, Mikhail Kudinov, Eyal Ronen, Eylon Yogev (the ePrint web metadata lists Kudinov first). Crossref 10.1109/SP46215.2023.10179381: IEEE S&P 2023, pp. 1435–1453, same order as the PDF | author: `Mikhail Kudinov and Andreas H{\"u}lsing and Eyal Ronen and Eylon Yogev` -> `Andreas H{\"u}lsing and Mikhail Kudinov and Eyal Ronen and Eylon Yogev`. *(optional)* add `doi = {10.1109/SP46215.2023.10179381}`, pages 1435–1453 |
| abri2025fp | VERIFIED | ePrint 2025/2069: authors Mehdi Abri, Jonathan Katz; "Published by the IACR in CRYPTO 2026" | none |
| fluhrer2024smaller | VERIFIED | ePrint 2024/018 page ("Smaller Sphincs$^{+}$") and PDF | *(optional)* the PDF's full title is "Smaller Sphincs+ or, Honey, I Shrunk the Signatures" |
| zakharov2026lattice | CORRECTED | ePrint 2026/1628 landing page (the PDF is blocked by robots) | author: `Dmitry Zakharov` -> `Dmytro Zakharov`; `Viktoriia Balatska` -> `Viktoria Balatska`; `Yaroslav Chopa` -> `Yaroslava Chopa`. Mikhail Kudinov is correct; order is correct |
| mateos2026wots | CORRECTED | ePrint 2026/374: single author | author: `J. Mateos` -> `Javier Mateos` |
| nick2026shrincs | VERIFIED | blog.blockstream.com post: H1 title exact, author Jonas Nick, 12 May 2026 | none |
| shrincs2026bip | VERIFIED | Google Groups bitcoindev HbVboXIFiG8: "SHRINCS: an efficient hash-based signature scheme for Bitcoin (first draft)". Posted by conduition on 26 Aug 2026 "on behalf of the SHRINCS Working Group" | none |
| rfc9955 | VERIFIED | rfc-editor.org/rfc/rfc9955: "Hybrid Signature Spectrums", July 2026; authors Nina Bindel, Britta Hale, Deirdre Connolly, Florence Driscoll; Crossref 10.17487/RFC9955 | none |
| cremers2021buff | VERIFIED | ePrint 2020/1525: 5 authors in order; "IEEE Symposium on Security and Privacy (S&P 2021)" | none |
| pqclean | VERIFIED | ePrint 2022/337 is the PQClean paper: Kannwischer, Schwabe, Stebila, Wiggers, "Improving Software Quality in Cryptography Standardization Projects". Crossref 10.1109/EuroSPW55150.2022.00010: IEEE EuroS&PW 2022 (SSR 2022 workshop), pp. 19–30 | *(optional)* add `doi = {10.1109/EuroSPW55150.2022.00010}`, pages 19–30 |
| bip8 | VERIFIED | BIP header: authors Shaolin Fry, Luke Dashjr; assigned 2017-02-01 | none |
| bip9 | VERIFIED | BIP header: Wuille, Todd, Maxwell, Russell; assigned 2015-10-04 | none |
| bip16 | VERIFIED | BIP header: Gavin Andresen; 2012-01-03 | none |
| bip32 | VERIFIED | BIP header: Pieter Wuille; 2012-02-11 | none |
| bip39 | VERIFIED | BIP header: Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe; 2013-09-10 | none |
| bip84 | VERIFIED | BIP header: Pavol Rusnak; 2017-12-28 | none |
| bip86 | VERIFIED | BIP header: Ava Chow; 2021-06-22 | none |
| bip141 | VERIFIED | BIP header: Lombrozo, Lau, Wuille; 2015-12-21 | none |
| bip148 | VERIFIED | BIP header: Shaolin Fry; 2017-03-12; title "Mandatory activation of segwit deployment" | none |
| bip340 | VERIFIED | BIP header: Wuille, Nick, Ruffing; 2020-01-19 | none |
| bip341 | VERIFIED | BIP header: Wuille, Nick, Towns; 2020-01-19 | none |
| bip342 | VERIFIED | BIP header: Wuille, Nick, Towns; 2020-01-19 | none |
| bip347 | VERIFIED | BIP header: Ethan Heilman, Armin Sabouri; 2023-12-11 | none |
| bip360 | VERIFIED | BIP header: Hunter Beast, Ethan Heilman, Isabel Foxen Duke; Version 0.12.1, dated 2026-07-24 in the changelog (assigned 2024-12-18) | *(optional)* add `month = jul` (date of v0.12.1) |
| bip361 | VERIFIED | BIP header: Lopp, Papathanasiou, Ian Smith, Joe Ross, Steve Vaile, Pierre-Luc Dallaire-Demers; assigned 2026-02-11 | none |
| bip110 | VERIFIED | BIP header: Dathon Ohm; assigned 2025-12-03; Status Closed; v1.0.1 dated 2026-08-09 | none |
| core30 | VERIFIED | bitcoincore.org/en/releases/30.0: published 10 Oct 2025 | none |
| ruffing2025taproot | VERIFIED | ePrint 2025/1307 | none |
| ruffing2018ml | VERIFIED | gnusha.org: From Tim Ruffing; Subject "Re: [bitcoin-dev] Transition to post-quantum"; 15 Feb 2018 | none (only the capitalisation of "post-quantum" differs) |
| bonneau2014fawkes | CORRECTED | Crossref 10.1007/978-3-319-12400-1_35 (pp. 350–358) and book DOI 10.1007/978-3-319-12400-1; Springer book page gives LNCS 8809 | volume: (missing) -> `8809`; editor: (missing) -> `Bruce Christianson and James Malcolm and Vashek Maty{\'a}{\v{s}} and Petr {\v{S}}venda and Frank Stajano and Jonathan Anderson` |
| heilman2024collider | VERIFIED | ePrint 2024/1802: 4 authors in order | none |
| heilman2024lamport | VERIFIED | Google Groups mR53go5gHIk: Ethan Heilman, Apr 2024, title "Signing a Bitcoin Transaction with Lamport Signatures (no changes needed)" | none |
| heilman2025stark | VERIFIED | delvingbitcoin.org/t/1584.json: title exact, Ethan Heilman, 7 Apr 2025 | none |
| levy2026qsb | VERIFIED | Repository README and paper/QSB.pdf page 1: "Quantum-Safe Bitcoin Transactions Without Softforks", Avihu Mordechai Levy (StarkWare), April 9, 2026 | *(optional)* author `Avihu M. Levy` -> `Avihu Mordechai Levy` (as printed) |
| starkware2026mined | VERIFIED | starkware.co blog: og:title "The first quantum-safe Bitcoin transaction has been mined", datePublished 2026-08-26 | none |
| corallo2024 | VERIFIED | Google Groups 8O857bRSVV8: Matt Corallo, Dec 2024, "Trivial QC signatures with clean upgrade path" | none |
| beast2025hourglass | VERIFIED | Google Groups zmg3U117aNc: Hunter Beast, Apr 2025, "Introducing Hourglass" | none |
| casey2026hourglass | VERIFIED | delvingbitcoin.org/t/2246.json: "Hourglass V2 Update", Mike Casey, 10 Feb 2026 | none |
| cruz2025qramp | VERIFIED | Google Groups 8PM6iZCeDMc: Agustín (shown as "Agustin") Cruz, 12 Feb 2025, title exact | none |
| lopp2025against | VERIFIED | gnusha.org: Jameson Lopp, "[bitcoindev] Against Allowing Quantum Recovery of Bitcoin", 16 Mar 2025 | none |
| dryja2025commit | VERIFIED | Google Groups LpWOcXMcvk8: Tadge Dryja, 28 May 2025, "Post-Quantum commit / reveal Fawkescoin variant as a soft fork" | none |
| conduition2026dropkick | CORRECTED | conduition.io/bitcoin/dropkick: og:title "DropKick ⚽️ - A Minimal Commit/Reveal Rescue Protocol", published 2026-08-01 | title: `{DropKick}: A Minimal Commit/Reveal {PQ} Rescue Protocol` -> `{DropKick}: A Minimal Commit/Reveal Rescue Protocol` ("PQ" is not in the title) |
| osuntokun2026stark | VERIFIED | Google Groups Q06piCEJhkI: Olaoluwa Osuntokun, 8 Apr 2026, title exact; README of the Roasbeef/bip32-pq-zkp repository found | none |
| wuille2026tripwire | CORRECTED | Google Groups aWYtPLVPZ3U: Pieter Wuille, 25 Jun 2026. The post proposes "Tripwire (P2XX-T)" and "Miner Lockdown (P2XX-ML)" | title: `Triggering {EC} Disabling (Tripwire and Miner Lockdown)` -> `Giving Teeth to Expected {EC} Disabling: {P2XX(-T)(-ML)}`; month: (missing) -> `jun` |
| wuille2026pqwitness | CORRECTED | delvingbitcoin.org/t/2702.json: "Segwit commitment to post-quantum witness data?", sipa (Pieter Wuille), 10 Jul 2026 | title: `Segwit Commitment to Post-Quantum Witness Data` -> `Segwit Commitment to Post-Quantum Witness Data?`; month: (missing) -> `jul` |
| buterin2024hardfork | VERIFIED | ethresear.ch/t/18901.json: vbuterin, 9 Mar 2024, title exact | none |
| sattath2023lifting | VERIFIED | ePrint 2023/362: Or Sattath, Shai Wyborski | none |
| optech2026aug | VERIFIED | bitcoinops.org: "Bitcoin Optech Newsletter #417", 2026-08-07 | *(optional)* add "#417" to the title or a note |

## Entries to remove or replace

None. Every cited work exists, and its identifier resolves to that work. In each case the source covers the topic the citation key implies, including `wuille2026tripwire`, whose post defines the Tripwire and Miner Lockdown triggers despite its different title.

## Notes on the items flagged in the brief

- **luo2026, haner2026ions**: author first names were wrong. The exact names are in the table, taken from the arXiv metadata and the PDF author lines.
- **cain2026, babbush2026**: author lists and titles are exact. babbush2026 is now published as PRX Quantum 7, 031001 (2026).
- **chevignard2026**: the title is exact, and the paper is confirmed for EUROCRYPT 2026.
- **webber2022**: AVS Quantum Science 4(1), article 013801 (2022).
- **mateos2026wots, zakharov2026lattice**: corrected as shown in the table.
- **abri2025fp**: author names are correct (Mehdi Abri, Jonathan Katz), and the paper is confirmed for CRYPTO 2026.
- **pqclean**: ePrint 2022/337 is correct, as are its authors and title. The venue is IEEE EuroS&PW 2022 (SSR 2022), pp. 19–30.
- **BIPs (39, 84, 86, 347, 110, 8, 9, 148)**: every author list matches the current header. BIP 86's author is currently shown as "Ava Chow".
- **nistir8547**: a final version exists, dated October 2026, with the same five authors and DOI 10.6028/NIST.IR.8547. The entry is correct as written.
- **nistir8610**: exists (May 2026), and the title is exact.
- **sp800230**: initial public draft dated 13 Apr 2026, by Moody and Dang.
- **rfc9955**: exists (July 2026), and the title and authors are correct.
- **willow2025**: Nature 638(8052):920–926.
- **gri2025**: "Quantum Threat Timeline Report 2025", published 9 Mar 2026. It is the latest edition, so year = 2026 is right.
- **Thread titles**:
  - corallo2024: correct.
  - osuntokun2026stark: correct.
  - dryja2025commit: correct (May 2025).
  - casey2026hourglass: correct.
  - wuille2026tripwire: title is wrong.
  - wuille2026pqwitness: title is missing the "?".
- **levy2026qsb**: the PDF is by Avihu Mordechai Levy (StarkWare), titled "Quantum-Safe Bitcoin Transactions Without Softforks" and dated 9 Apr 2026.
- **bonneau2014fawkes**: published in LNCS 8809; the six editors are listed in the table.
- **falcon2020**: Specification v1.2 (1 Oct 2020); the ten authors are correct.
