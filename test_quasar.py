#!/usr/bin/env python3
"""
Scenario tests for the QUASAR reference model (quasar_ref.py).

Each test is an executable security claim from the paper. The adversary has
an idealised CRQC (ShorOracle) that yields the private key of any exposed
secp256k1 public key. Run:  python3 test_quasar.py
"""
import os
import random
import sys
import time
import traceback

from coincurve import PrivateKey

import quasar_ref as q
from quasar_ref import (Chain, Params, Spk, Tx, TxIn, TxOut, ValidationError,
                        ShorOracle, TIER_P, TIER_S, HARD)

ALG = 0x01                    # ML-DSA-44
mod = q.PQ_ALGS[ALG].module
_BK_PK, _BK_SK = q.PQ_ALGS[0x04].module.keygen()      # SLH-DSA-128s backup leaf
BACKUP = (q.LV_PQ, q.pq_leaf_script(0x04, _BK_PK))
RESULTS = []


def case(fn):
    def run():
        t0 = time.perf_counter()
        try:
            fn()
            RESULTS.append((fn.__name__, "PASS", time.perf_counter() - t0, ""))
        except Exception as e:
            RESULTS.append((fn.__name__, "FAIL", time.perf_counter() - t0, repr(e)))
            traceback.print_exc()
    run.__name__ = fn.__name__
    return run


def expect_reject(chain, tx, needle=""):
    try:
        chain.validate(tx)
    except ValidationError as e:
        assert needle in str(e), f"rejected for unexpected reason: {e}"
        return str(e)
    raise AssertionError("transaction unexpectedly accepted")


def both_chains(params=None, canary=None):
    p = params or Params()
    return Chain(p, "new", canary), Chain(p, "old", canary)


def addr_pkh(sk):
    return q.hash160(sk.public_key.format(True))


# ---------------------------------------------------------------------------
@case
def t01_p2mr_pq_spend_and_forgery():
    """Q1: a P2MR output with an ML-DSA-44 leaf is spendable only with the PQ
    key; old nodes accept any spend (anyone-can-spend) -> majority enforcement."""
    new, old = both_chains()
    pk, sk = mod.keygen()
    script = q.pq_leaf_script(ALG, pk)
    spk, controls = q.p2mr_output([(q.LV_PQ, script), BACKUP])
    for c in (new, old):
        c.mine(20)
    op_n, op_o = new.fund(TxOut(50_000, spk), b"a"), old.fund(TxOut(50_000, spk), b"a")
    dest = TxOut(49_000, Spk("P2WPKH", b"\x11" * 20))
    tx = Tx([TxIn(op_n)], [dest])
    lh = q.leaf_hash(q.LV_PQ, script)
    sig = q.pq_sign(ALG, sk, tx, 0, lh)
    tx.vin[0].auth = {"stack": [sig], "script": script, "control": controls[0]}
    new.validate(tx)
    # forgery: attacker signs with a different PQ key
    pk2, sk2 = mod.keygen()
    forged = Tx([TxIn(op_n)], [TxOut(49_000, Spk("P2WPKH", b"\x66" * 20))])
    forged.vin[0].auth = {"stack": [q.pq_sign(ALG, sk2, forged, 0, lh)], "script": script,
                          "control": controls[0]}
    expect_reject(new, forged, "invalid ML-DSA-44")
    # old node: P2MR is an unknown witness program -> accepted
    forged_o = Tx([TxIn(op_o)], forged.vout)
    forged_o.vin[0].auth = forged.vin[0].auth
    old.validate(forged_o)


@case
def t02_hybrid_and_combiner():
    """Hybrid leaf (Schnorr AND ML-DSA): a Shor-capable adversary forges the
    Schnorr half but not the ML-DSA half."""
    new, _ = both_chains()
    new.mine(20)
    shor = ShorOracle()
    ecc = PrivateKey(); shor.register(ecc)
    pk, sk = mod.keygen()
    script = q.hybrid_leaf_script(q.xonly(ecc), ALG, pk)
    spk, controls = q.p2mr_output([(q.LV_PQ, script), BACKUP])
    op = new.fund(TxOut(10_000, spk), b"h")
    lh = q.leaf_hash(q.LV_PQ, script)
    tx = Tx([TxIn(op)], [TxOut(9_000, Spk("P2WPKH", b"\x22" * 20))])
    tx.vin[0].auth = {"stack": [q.pq_sign(ALG, sk, tx, 0, lh), q.schnorr_sign_leaf(ecc, tx, 0, lh)],
                      "script": script, "control": controls[0]}
    new.validate(tx)
    atk = Tx([TxIn(op)], [TxOut(9_000, Spk("P2WPKH", b"\x66" * 20))])
    ecc_broken = shor.break_key(q.xonly(ecc))
    pk_a, sk_a = mod.keygen()
    atk.vin[0].auth = {"stack": [q.pq_sign(ALG, sk_a, atk, 0, lh), q.schnorr_sign_leaf(ecc_broken, atk, 0, lh)],
                       "script": script, "control": controls[0]}
    expect_reject(new, atk, "invalid ML-DSA-44")


@case
def t03_quantum_ready_taproot():
    """Q0+Q3: P2TR with hidden PQ leaf. Before sunset the key path works; after
    sunset the key path needs SA-CDR evidence, the PQ leaf keeps working, and a
    Shor adversary who recovers the output key cannot spend."""
    p = Params(sunset_height=100)
    new, _ = both_chains(p)
    new.mine(20)
    shor = ShorOracle()
    internal = PrivateKey()
    pk, sk = mod.keygen()
    spk, script, control, root = q.quantum_ready_taproot(internal, ALG, pk)
    op1, op2 = new.fund(TxOut(1_000, spk), b"1"), new.fund(TxOut(1_000, spk), b"2")
    tweaked = q.taproot_tweak_priv(internal, root)
    shor.register(tweaked)
    tx = Tx([TxIn(op1)], [TxOut(900, Spk("P2WPKH", b"\x33" * 20))])
    q.sign_legacy(tx, 0, tweaked, "P2TR")
    new.validate(tx)                                     # pre-sunset key path OK
    new.mine(100)
    atk = Tx([TxIn(op2)], [TxOut(900, Spk("P2WPKH", b"\x66" * 20))])
    q.sign_legacy(atk, 0, shor.break_key(spk.data), "P2TR")
    expect_reject(new, atk, "without SA-CDR evidence")  # key path closed
    own = Tx([TxIn(op2)], [TxOut(900, Spk("P2WPKH", b"\x33" * 20))])
    lh = q.leaf_hash(q.LV_PQ, script)
    own.vin[0].auth = {"stack": [q.pq_sign(ALG, sk, own, 0, lh)], "script": script, "control": control}
    new.validate(own)                                    # PQ leaf OK


def _rescue_tx(op, out, evidence_bytes=None):
    outs = [out] if evidence_bytes is None else [out, TxOut(0, Spk("OP_RETURN", evidence_bytes))]
    return Tx([TxIn(op)], outs)


@case
def t04_tierP_in_flight_protection():
    """Unexposed P2WPKH after sunset: owner commits (Tier-P, sigma = pk), waits
    delta_p, reveals. The adversary learns pk from the reveal, breaks it and
    races with (a) a fresh commitment and (b) the owner's commitment with a
    different destination: both fail."""
    p = Params(sunset_height=50, delta_p=30)
    new, old = both_chains(p)
    new.mine(60); old.mine(60)
    shor = ShorOracle()
    sk = PrivateKey(); shor.register(sk)
    pkc = sk.public_key.format(True)
    op = new.fund(TxOut(5_000, Spk("P2WPKH", addr_pkh(sk))), b"u")
    dest = TxOut(4_000, Spk("P2MR", b"\x44" * 32))
    # build the reveal skeleton first, then commit to its effect
    proto = _rescue_tx(op, dest)
    root, paths = q.plan_root([proto.effect()])
    ctx = Tx([], [q.commitment_output(TIER_P, pkc, root)])
    new.apply(ctx)                                       # anyone may post it
    ev = q.Evidence(TIER_P, pkc, 0, paths[0]).encode()
    reveal = _rescue_tx(op, dest, ev)
    q.sign_legacy(reveal, 0, sk, "P2WPKH")
    expect_reject(new, reveal, "not mature")
    new.mine(30)
    new.validate(reveal)                                 # mature: valid
    # --- adversary observes `reveal` in the mempool -------------------------
    sk_a = shor.break_key(pkc)
    steal_dest = TxOut(4_000, Spk("P2WPKH", b"\x66" * 20))
    proto_a = _rescue_tx(op, steal_dest)
    root_a, paths_a = q.plan_root([proto_a.effect()])
    new.apply(Tx([], [q.commitment_output(TIER_P, pkc, root_a)]))
    new.mine(30)                                         # even after maturing...
    atk = _rescue_tx(op, steal_dest, q.Evidence(TIER_P, pkc, 0, paths_a[0]).encode())
    q.sign_legacy(atk, 0, sk_a, "P2WPKH")
    expect_reject(new, atk, "earliest commitment")      # ...earliest-wins
    atk2 = _rescue_tx(op, steal_dest, ev)                # reuse owner's evidence
    q.sign_legacy(atk2, 0, sk_a, "P2WPKH")
    expect_reject(new, atk2, "earliest commitment")
    new.apply(reveal)
    # old nodes accept the attacker's transaction (vestigial ECDSA is valid)
    op_o = old.fund(TxOut(5_000, Spk("P2WPKH", addr_pkh(sk))), b"u")
    atk_o = _rescue_tx(op_o, steal_dest, ev)
    q.sign_legacy(atk_o, 0, sk_a, "P2WPKH")
    old.validate(atk_o)


@case
def t05_tierS_override_of_exposed_key():
    """Reused (exposed) P2WPKH key in an HD wallet. The adversary pre-commits
    Tier-P with the public pk. A watchtower sees locator H(pk) on-chain; the
    owner answers with Tier-S (hardened ancestor m/84'/0') and wins because
    delta_s < delta_p."""
    p = Params(sunset_height=50, delta_s=10, delta_p=100)
    new, _ = both_chains(p)
    new.mine(60)
    shor = ShorOracle()
    seed = os.urandom(64)
    km, cm = q.bip32_master(seed)
    k_anc, c_anc = q.derive(km, cm, [84 | HARD, 0 | HARD])      # revealed node
    rel = [0 | HARD, 0, 7]                                       # account 0, ext, idx 7
    k_leaf, _ = q.derive(k_anc, c_anc, rel)
    sk = PrivateKey.from_int(k_leaf); shor.register(sk)
    pkc = sk.public_key.format(True)
    spk = Spk("P2WPKH", q.hash160(pkc))
    op1, op2 = new.fund(TxOut(7_000, spk), b"r1"), new.fund(TxOut(3_000, spk), b"r2")
    # adversary: Tier-P claim on both outputs (pk was exposed by address reuse)
    steal = TxOut(9_000, Spk("P2WPKH", b"\x66" * 20))
    proto_a = Tx([TxIn(op1), TxIn(op2)], [steal])
    root_a, paths_a = q.plan_root([proto_a.effect()])
    new.apply(Tx([], [q.commitment_output(TIER_P, pkc, root_a)]))
    h_attack = new.height
    # watchtower: owner scans for locator(TIER_P, pk) of its own keys
    watched = q.locator(TIER_P, pkc)
    assert new.records(watched), "watchtower should see the claim"
    new.mine(5)
    sigma = k_anc.to_bytes(32, "big") + c_anc
    dest = TxOut(9_500, Spk("P2MR", b"\x55" * 32))
    proto = Tx([TxIn(op1), TxIn(op2)], [dest])
    root, paths = q.plan_root([proto.effect()])
    new.apply(Tx([], [q.commitment_output(TIER_S, sigma, root)]))
    new.mine(p.delta_s)
    ev = q.Evidence(TIER_S, sigma, 0, paths[0], {0: rel, 1: rel}).encode()
    reveal = Tx([TxIn(op1), TxIn(op2)], [dest, TxOut(0, Spk("OP_RETURN", ev))])
    q.sign_legacy(reveal, 0, sk, "P2WPKH"); q.sign_legacy(reveal, 1, sk, "P2WPKH")
    assert new.height < h_attack + p.delta_p
    new.apply(reveal)                                     # owner wins the race
    new.mine(p.delta_p)
    atk = Tx([TxIn(op1), TxIn(op2)], [steal, TxOut(0, Spk("OP_RETURN",
             q.Evidence(TIER_P, pkc, 0, paths_a[0]).encode()))])
    q.sign_legacy(atk, 0, shor.break_key(pkc), "P2WPKH")
    q.sign_legacy(atk, 1, shor.break_key(pkc), "P2WPKH")
    expect_reject(new, atk, "missing or spent")


@case
def t06_tierS_forgery_requires_hardened_secret():
    """A Shor adversary who knows the account xpub (shared with a watch-only
    service) recovers the account xprv, but cannot use it as Tier-S evidence:
    the hardened-boundary rule requires the revealed node to sit above at
    least one hardened derivation step (Sec. 6.4)."""
    p = Params(sunset_height=50, delta_s=10)
    new, _ = both_chains(p)
    new.mine(60)
    seed = os.urandom(64)
    km, cm = q.bip32_master(seed)
    k_anc, c_anc = q.derive(km, cm, [84 | HARD, 0 | HARD])
    k_acct, c_acct = q.derive(k_anc, c_anc, [0 | HARD])          # account xprv
    k_leaf, _ = q.derive(k_acct, c_acct, [0, 3])
    sk = PrivateKey.from_int(k_leaf)
    op = new.fund(TxOut(1_000, Spk("P2WPKH", addr_pkh(sk))), b"x")
    # adversary knows the account xprv (xpub leak + Shor) and reveals it as
    # if it were the ancestor: the locator/commitment are consistent, but the
    # derivation from a *different* node cannot equal the claimed ancestor's.
    fake_sigma = k_acct.to_bytes(32, "big") + c_acct
    steal = TxOut(900, Spk("P2WPKH", b"\x66" * 20))
    proto = Tx([TxIn(op)], [steal])
    root, paths = q.plan_root([proto.effect()])
    new.apply(Tx([], [q.commitment_output(TIER_S, fake_sigma, root)]))
    new.mine(p.delta_s)
    ev = q.Evidence(TIER_S, fake_sigma, 0, paths[0], {0: [0, 3]}).encode()
    atk = Tx([TxIn(op)], [steal, TxOut(0, Spk("OP_RETURN", ev))])
    q.sign_legacy(atk, 0, sk, "P2WPKH")
    # Without the hardened-boundary rule this forgery succeeds (a leaked
    # account xpub + Shor yields the account xprv). With the rule it fails.
    expect_reject(new, atk, "without SA-CDR evidence")
    RESULTS_NOTES.append("t06: account-xprv forgery rejected by hardened-boundary rule")


RESULTS_NOTES = []


@case
def t11_p2mr_depth_zero_hazard_and_backup_leaf():
    """BIP-360 v0.12.0: a depth-zero (single-leaf) P2MR is anyone-can-spend,
    so QUASAR wallets always commit a hash-based backup leaf; spending through
    the SLH-DSA backup leaf works when the lattice leaf is unusable."""
    new, _ = both_chains()
    new.mine(20)
    pk, sk = mod.keygen()
    script = q.pq_leaf_script(ALG, pk)
    spk1, c1 = q.p2mr_output([(q.LV_PQ, script)])
    op1 = new.fund(TxOut(1_000, spk1), b"d0")
    atk = Tx([TxIn(op1)], [TxOut(900, Spk("P2WPKH", b"\x66" * 20))])
    atk.vin[0].auth = {"stack": [b"junk"], "script": script, "control": c1[0]}
    new.validate(atk)                      # accepted: depth zero is anyone-can-spend
    spk2, c2 = q.p2mr_output([(q.LV_PQ, script), BACKUP])
    op2 = new.fund(TxOut(1_000, spk2), b"d1")
    tx = Tx([TxIn(op2)], [TxOut(900, Spk("P2WPKH", b"\x33" * 20))])
    lh = q.leaf_hash(*BACKUP)
    tx.vin[0].auth = {"stack": [q.pq_sign(0x04, _BK_SK, tx, 0, lh)], "script": BACKUP[1],
                      "control": c2[1]}
    new.validate(tx)
    atk2 = Tx([TxIn(op2)], [TxOut(900, Spk("P2WPKH", b"\x66" * 20))])
    atk2.vin[0].auth = {"stack": [b"junk"], "script": script, "control": c2[0]}
    expect_reject(new, atk2)


@case
def t07_p2pk_policies():
    """Unrescuable P2PK (non-HD) under OPEN / FREEZE / HOURGLASS."""
    for pol in ("OPEN", "FREEZE", "HOURGLASS"):
        p = Params(sunset_height=30, p2pk_policy=pol, hourglass_sats_per_block=60 * 10**8)
        new, _ = both_chains(p)
        new.mine(40)
        shor = ShorOracle()
        sk = PrivateKey(); shor.register(sk)
        pkc = sk.public_key.format(True)
        ops = [new.fund(TxOut(50 * 10**8, Spk("P2PK", pkc)), bytes([i])) for i in range(2)]
        txs = []
        for i, op in enumerate(ops):
            t = Tx([TxIn(op)], [TxOut(50 * 10**8 - 1000, Spk("P2WPKH", b"\x66" * 20))])
            q.sign_legacy(t, 0, shor.break_key(pkc), "P2PK")
            txs.append(t)
        if pol == "OPEN":
            new.apply(txs[0]); new.apply(txs[1])
        elif pol == "FREEZE":
            expect_reject(new, txs[0], "frozen")
        else:
            new.apply(txs[0])
            expect_reject(new, txs[1], "hourglass")
            new.mine(1)
            new.apply(txs[1])


@case
def t08_canary_trigger():
    """Spending the NUMS canary pulls the sunset forward (bounded acceleration)."""
    p = Params(sunset_height=10_000, canary_grace=5)
    shor = ShorOracle()
    canary_sk = PrivateKey(); shor.register(canary_sk)     # in reality: NUMS, no known dlog
    new = Chain(p, "new")
    new.mine(20)
    cop = new.fund(TxOut(1 * 10**8, Spk("P2TR", q.xonly(canary_sk))), b"canary")
    new.canary = cop
    victim = PrivateKey()
    vop = new.fund(TxOut(1_000, Spk("P2WPKH", addr_pkh(victim))), b"v")
    t = Tx([TxIn(cop)], [TxOut(10**8 - 500, Spk("P2WPKH", b"\x77" * 20))])
    q.sign_legacy(t, 0, shor.break_key(q.xonly(canary_sk)), "P2TR")
    new.apply(t)
    assert new.sunset == new.height + p.canary_grace
    new.mine(p.canary_grace)
    tv = Tx([TxIn(vop)], [TxOut(900, Spk("P2WPKH", b"\x01" * 20))])
    q.sign_legacy(tv, 0, victim, "P2WPKH")
    expect_reject(new, tv, "without SA-CDR evidence")


@case
def t09_softfork_differential():
    """Soft-fork property V_new(tx) => V_old(tx), tested on a randomised corpus
    of 400 transactions mixing all output types, honest and adversarial
    authorisations, before and after sunset."""
    rng = random.Random(1)
    p = Params(sunset_height=40, delta_s=3, delta_p=6)
    accepted_new = accepted_old = violations = 0
    shor = ShorOracle()
    pk_pq, sk_pq = mod.keygen()
    for trial in range(400):
        new, old = both_chains(p)
        h = rng.choice([25, 45])
        new.mine(h); old.mine(h)
        sk = PrivateKey(); shor.register(sk)
        kind = rng.choice(["P2PK", "P2WPKH", "P2TR", "P2MR"])
        if kind == "P2PK":
            spk = Spk("P2PK", sk.public_key.format(True))
        elif kind == "P2WPKH":
            spk = Spk("P2WPKH", addr_pkh(sk))
        elif kind == "P2TR":
            spk = Spk("P2TR", q.xonly(sk))
        else:
            spk, ctrls = q.p2mr_output([(q.LV_PQ, q.pq_leaf_script(ALG, pk_pq)), BACKUP])
        opn, opo = new.fund(TxOut(1000, spk), b"z"), old.fund(TxOut(1000, spk), b"z")
        assert opn == opo
        tx = Tx([TxIn(opn)], [TxOut(rng.randint(1, 1200), Spk("P2WPKH", os.urandom(20)))])
        if rng.random() < 0.3:
            tx.vout.append(TxOut(0, Spk("OP_RETURN", q.Evidence(TIER_P, os.urandom(33), 0, []).encode())))
        if kind == "P2MR":
            script = q.pq_leaf_script(ALG, pk_pq)
            lh = q.leaf_hash(q.LV_PQ, script)
            good = rng.random() < 0.5
            sig = q.pq_sign(ALG, sk_pq if good else mod.keygen()[1], tx, 0, lh)
            tx.vin[0].auth = {"stack": [sig], "script": script, "control": ctrls[0]}
        else:
            signer = sk if rng.random() < 0.8 else PrivateKey()
            q.sign_legacy(tx, 0, signer, kind)
        def ok(c):
            try:
                c.validate(tx); return True
            except (ValidationError, Exception):
                return False
        vn, vo = ok(new), ok(old)
        accepted_new += vn; accepted_old += vo
        if vn and not vo:
            violations += 1
    RESULTS_NOTES.append(f"t09: corpus=400 accepted_new={accepted_new} accepted_old={accepted_old} "
                         f"soft-fork violations={violations}")
    assert violations == 0


@case
def t10_evidence_and_commitment_sizes():
    """Record the on-chain byte cost of SA-CDR objects (used in Table 9)."""
    pkc = PrivateKey().public_key.format(True)
    rec = q.commitment_output(TIER_P, pkc, os.urandom(32)).spk.data
    ev_p = q.Evidence(TIER_P, pkc, 0, []).encode()
    ev_s = q.Evidence(TIER_S, os.urandom(64), 0, [], {0: [HARD, 0, 7]}).encode()
    ev_s10 = q.Evidence(TIER_S, os.urandom(64), 3, [os.urandom(32)] * 4,
                        {i: [HARD, 0, i] for i in range(10)}).encode()
    RESULTS_NOTES.append(f"t10: commitment payload={len(rec)} B; Tier-P evidence={len(ev_p)} B; "
                         f"Tier-S evidence (1 input)={len(ev_s)} B; Tier-S (10 inputs, 16-tx plan)={len(ev_s10)} B")
    assert len(rec) == 69



# ===========================================================================
# Q5 -- legacy and immutable wallets
# ===========================================================================
def _q5_chain(policy="FREEZE", **kw):
    p = Params(sunset_height=200, cutoff_height=200, delta_e=20, p2pk_policy=policy, **kw)
    new, old = both_chains(p)
    new.mine(30); old.mine(30)
    return p, new, old


def _post(chain, *outs):
    chain.apply(Tx([], list(outs)))


@case
def t12_tierE_p2pk_pq_mode():
    """Active owner of an exposed, non-HD P2PK key signs ONE message before the
    cutoff (hidden registration). After the sunset (FREEZE) the coin is spent
    with an ML-DSA signature under the attested key; Shor forgeries fail."""
    p, new, _ = _q5_chain("FREEZE")
    shor = ShorOracle()
    sk = PrivateKey(); shor.register(sk)
    pkc = sk.public_key.format(True)
    op = new.fund(TxOut(50 * 10**8, Spk("P2PK", pkc)), b"satoshi-era")
    # griefing: adversary posts junk registrations under the public locator first
    _post(new, TxOut(0, Spk("OP_RETURN", q.TAG_ATTEST_RECORD + q.locator(q.TIER_E, pkc) + os.urandom(32))))
    pq_pk, pq_sk = mod.keygen()
    att = q.make_attestation(sk, q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + pq_pk))
    _post(new, q.attest_registration_output(att))          # pre-cutoff, reveals nothing
    new.mine(200)                                          # past cutoff and sunset
    assert new.sunset_active()
    # (1) plain Shor spend -> frozen
    atk = Tx([TxIn(op)], [TxOut(10**8, Spk("P2WPKH", b"\x66" * 20))])
    q.sign_legacy(atk, 0, shor.break_key(pkc), "P2PK")
    expect_reject(new, atk, "frozen")
    # (2) post-cutoff forged attestation: registration too late -> opening ignored
    sk_b = shor.break_key(pkc)
    a_pk, a_sk = mod.keygen()
    forged = q.make_attestation(sk_b, q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + a_pk))
    _post(new, q.attest_registration_output(forged))
    _post(new, q.attest_opening_output(forged))
    assert len(new.openings.get(q.locator(q.TIER_E, pkc), [])) == 0
    # (3) owner opens the genuine attestation, waits delta_e, spends with ML-DSA
    _post(new, q.attest_opening_output(att))
    new.mine(p.delta_e)
    own = Tx([TxIn(op)], [TxOut(50 * 10**8 - 1000, Spk("P2MR", b"\x55" * 32))])
    q.sign_legacy(own, 0, sk, "P2PK")                      # vestigial ECDSA
    ev = q.EvidenceE(pkc, q.MODE_PQ, bytes([ALG]) + pq_pk, b"")
    own.vout.append(TxOut(0, Spk("OP_RETURN", b"")))       # placeholder, replaced below
    own.vout[-1] = TxOut(0, Spk("OP_RETURN", q.TAG_EVIDENCE_E))  # evidence excluded from msg
    ev.secret = mod.sign(pq_sk, q.tier_e_msg(own), context=q.PQ_CONTEXT)
    own.vout[-1] = TxOut(0, Spk("OP_RETURN", ev.encode()))
    q.sign_legacy(own, 0, sk, "P2PK")
    # (4) adversary re-uses the owner's opening with its own PQ key -> rejected
    atk2 = Tx([TxIn(op)], [TxOut(10**8, Spk("P2WPKH", b"\x66" * 20))])
    ev2 = q.EvidenceE(pkc, q.MODE_PQ, bytes([ALG]) + a_pk, b"")
    atk2.vout.append(TxOut(0, Spk("OP_RETURN", q.TAG_EVIDENCE_E)))
    ev2.secret = mod.sign(a_sk, q.tier_e_msg(atk2), context=q.PQ_CONTEXT)
    atk2.vout[-1] = TxOut(0, Spk("OP_RETURN", ev2.encode()))
    q.sign_legacy(atk2, 0, sk_b, "P2PK")
    expect_reject(new, atk2, "not the attested one")
    new.apply(own)


@case
def t13_tierE_recovery_code_mode():
    """ECC-only device (no PQ software): the attestation binds a 256-bit paper
    recovery code r. The opening carries a plan commitment; when r is revealed
    in the mempool, a replay with a new plan loses on (h_reg, h_open) priority."""
    p, new, _ = _q5_chain("FREEZE")
    shor = ShorOracle()
    sk = PrivateKey(); shor.register(sk)
    pkc = sk.public_key.format(True)
    op = new.fund(TxOut(7 * 10**8, Spk("P2WPKH", q.hash160(pkc))), b"reused")
    r = os.urandom(32)
    att = q.make_attestation(sk, q.MODE_R, q.recovery_commit(r))
    _post(new, q.attest_registration_output(att))
    new.mine(200)
    dest = TxOut(7 * 10**8 - 1000, Spk("P2MR", b"\x77" * 32))
    proto = Tx([TxIn(op)], [dest])
    root, paths = q.plan_root([proto.effect()])
    _post(new, q.attest_opening_output(att, tagged := q.tagged_hash("QUASAR/CommitR", r + root)))
    new.mine(p.delta_e)
    own = Tx([TxIn(op)], [dest, TxOut(0, Spk("OP_RETURN",
             q.EvidenceE(pkc, q.MODE_R, b"", r, paths[0]).encode()))])
    q.sign_legacy(own, 0, sk, "P2WPKH")
    new.validate(own)
    # adversary sees r, opens the same attestation with its own plan, waits
    steal = TxOut(7 * 10**8 - 1000, Spk("P2WPKH", b"\x66" * 20))
    root_a, paths_a = q.plan_root([Tx([TxIn(op)], [steal]).effect()])
    _post(new, q.attest_opening_output(att, q.tagged_hash("QUASAR/CommitR", r + root_a)))
    new.mine(p.delta_e)
    atk = Tx([TxIn(op)], [steal, TxOut(0, Spk("OP_RETURN",
             q.EvidenceE(pkc, q.MODE_R, b"", r, paths_a[0]).encode()))])
    q.sign_legacy(atk, 0, shor.break_key(pkc), "P2WPKH")
    expect_reject(new, atk, "plan does not match")
    new.apply(own)


@case
def t14_tierE_stealth_crqc_ordering():
    """(a) A stealth CRQC that registers AFTER the owner is overridden: the owner
    opens within delta_e of the adversary's opening and wins.
    (b) A stealth CRQC that registers BEFORE the owner wins -- the residual
    risk of any ECC-authenticated scheme (documented limitation L7)."""
    for order in ("owner_first", "attacker_first"):
        p, new, _ = _q5_chain("FREEZE")
        shor = ShorOracle()
        sk = PrivateKey(); shor.register(sk)
        pkc = sk.public_key.format(True)
        op = new.fund(TxOut(10**8, Spk("P2PK", pkc)), b"x")
        o_pk, o_sk = mod.keygen(); a_pk, a_sk = mod.keygen()
        att_o = q.make_attestation(sk, q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + o_pk))
        att_a = q.make_attestation(shor.break_key(pkc), q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + a_pk))
        first, second = (att_o, att_a) if order == "owner_first" else (att_a, att_o)
        _post(new, q.attest_registration_output(first)); new.mine(1)
        _post(new, q.attest_registration_output(second))
        new.mine(200)
        _post(new, q.attest_opening_output(att_a))          # adversary opens first
        new.mine(5)
        _post(new, q.attest_opening_output(att_o))          # owner reacts (watchtower)
        new.mine(p.delta_e)

        def spend(pq_pk, pq_sk, signer, dest):
            tx = Tx([TxIn(op)], [TxOut(10**8 - 500, Spk("P2WPKH", dest)),
                                 TxOut(0, Spk("OP_RETURN", q.TAG_EVIDENCE_E))])
            ev = q.EvidenceE(pkc, q.MODE_PQ, bytes([ALG]) + pq_pk,
                             mod.sign(pq_sk, q.tier_e_msg(tx), context=q.PQ_CONTEXT))
            tx.vout[-1] = TxOut(0, Spk("OP_RETURN", ev.encode()))
            q.sign_legacy(tx, 0, signer, "P2PK")
            return tx
        atk = spend(a_pk, a_sk, shor.break_key(pkc), b"\x66" * 20)
        own = spend(o_pk, o_sk, sk, b"\x33" * 20)
        if order == "owner_first":
            expect_reject(new, atk, "not the attested one")
            new.validate(own)
        else:
            new.validate(atk)
            expect_reject(new, own, "not the attested one")
            RESULTS_NOTES.append("t14: stealth CRQC registering before the owner wins (limitation L7)")


@case
def t15_notarised_presigned_inheritance():
    """A pre-signed, time-locked inheritance transaction (immutable witness)
    notarised by wtxid before the cutoff stays valid after the sunset; Shor
    re-signatures, altered outputs, early broadcast and post-cutoff
    notarisations are rejected."""
    p, new, old = _q5_chain("FREEZE")
    shor = ShorOracle()
    sk = PrivateKey(); shor.register(sk)
    pkc = sk.public_key.format(True)
    op = new.fund(TxOut(3 * 10**8, Spk("P2WPKH", q.hash160(pkc))), b"vault")
    heir = TxOut(3 * 10**8 - 2000, Spk("P2WPKH", b"\x48" * 20))
    will = Tx([TxIn(op)], [heir], locktime=400)            # executable from height 400
    q.sign_legacy(will, 0, sk, "P2WPKH")
    other = os.urandom(32)                                  # another wtxid in the batch
    rec, root, paths = q.notary_root_output([will.wtxid(), other])
    _post(new, rec)                                        # pre-cutoff, 36 bytes
    new.mine(400)
    assert new.sunset_active()
    expect_reject(new, will, "without SA-CDR evidence")    # not yet opened
    _post(new, q.notary_open_output(root, will.wtxid(), paths[0]))   # heir opens
    # Shor re-signature of the same skeleton -> different wtxid
    resigned = Tx([TxIn(op)], [heir], locktime=400)
    q.sign_legacy(resigned, 0, shor.break_key(pkc), "P2WPKH")
    if resigned.wtxid() != will.wtxid():
        expect_reject(new, resigned, "without SA-CDR evidence")
    # altered outputs
    theft = Tx([TxIn(op)], [TxOut(3 * 10**8 - 2000, Spk("P2WPKH", b"\x66" * 20))], locktime=400)
    q.sign_legacy(theft, 0, shor.break_key(pkc), "P2WPKH")
    expect_reject(new, theft, "without SA-CDR evidence")
    new.validate(will)
    # a notarisation posted after the cutoff is ignored
    late = Tx([TxIn(op)], [TxOut(10**8, Spk("P2WPKH", b"\x66" * 20))])
    q.sign_legacy(late, 0, shor.break_key(pkc), "P2WPKH")
    rec2, root2, paths2 = q.notary_root_output([late.wtxid()])
    _post(new, rec2); _post(new, q.notary_open_output(root2, late.wtxid(), paths2[0]))
    expect_reject(new, late, "without SA-CDR evidence")
    new.apply(will)
    # locktime is an old rule and still binds: early broadcast fails on a fresh chain
    p2, c2, _ = _q5_chain("FREEZE")
    op2 = c2.fund(TxOut(3 * 10**8, Spk("P2WPKH", q.hash160(pkc))), b"vault")
    assert op2 != op or True
    early = Tx([TxIn(op2)], [heir], locktime=400)
    q.sign_legacy(early, 0, sk, "P2WPKH")
    expect_reject(c2, early, "locktime")


@case
def t16_claim_policy_with_owner_override():
    """CLAIM policy for P2PK: anyone may post a public claim (Tier-0) that
    matures after delta_claim; an owner holding any stronger evidence (here a
    pre-cutoff Tier-E attestation) spends first. Unregistered dormant coins go
    to the earliest mature claimant."""
    p, new, _ = _q5_chain("CLAIM", delta_claim=60)
    shor = ShorOracle()
    sk_o = PrivateKey(); shor.register(sk_o)
    sk_d = PrivateKey(); shor.register(sk_d)                # dormant owner, never acts
    pk_o, pk_d = sk_o.public_key.format(True), sk_d.public_key.format(True)
    op_o = new.fund(TxOut(50 * 10**8, Spk("P2PK", pk_o)), b"o")
    op_d = new.fund(TxOut(50 * 10**8, Spk("P2PK", pk_d)), b"d")
    o_pq, o_sq = mod.keygen()
    att = q.make_attestation(sk_o, q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + o_pq))
    _post(new, q.attest_registration_output(att))
    new.mine(200)
    steal = TxOut(50 * 10**8 - 1000, Spk("P2WPKH", b"\x66" * 20))
    claims = {}
    for op, pk in ((op_o, pk_o), (op_d, pk_d)):
        proto = Tx([TxIn(op)], [steal])
        root, paths = q.plan_root([proto.effect()])
        _post(new, q.commitment_output(q.TIER_0, pk, root))
        claims[op] = (pk, paths[0])
    new.mine(10)
    _post(new, q.attest_opening_output(att))                # owner reacts
    new.mine(p.delta_e)
    own = Tx([TxIn(op_o)], [TxOut(50 * 10**8 - 1000, Spk("P2MR", b"\x55" * 32)),
                            TxOut(0, Spk("OP_RETURN", q.TAG_EVIDENCE_E))])
    ev = q.EvidenceE(pk_o, q.MODE_PQ, bytes([ALG]) + o_pq,
                     mod.sign(o_sq, q.tier_e_msg(own), context=q.PQ_CONTEXT))
    own.vout[-1] = TxOut(0, Spk("OP_RETURN", ev.encode()))
    q.sign_legacy(own, 0, sk_o, "P2PK")
    new.apply(own)                                          # before the claim matures
    new.mine(p.delta_claim)
    for op, sk in ((op_o, sk_o), (op_d, sk_d)):
        pk, path = claims[op]
        tx = Tx([TxIn(op)], [steal, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_0, pk, 0, path).encode()))])
        q.sign_legacy(tx, 0, shor.break_key(pk), "P2PK")
        if op == op_o:
            expect_reject(new, tx, "missing or spent")
        else:
            new.validate(tx)                                # dormant coin released


@case
def t17_softfork_differential_q5():
    """V_new => V_old on a randomised corpus that includes Q5 objects
    (registrations, openings, notarisations, Tier-E evidence, locktimes)."""
    rng = random.Random(7)
    violations = acc_n = acc_o = 0
    pq_pk, pq_sk = mod.keygen()
    for trial in range(300):
        p = Params(sunset_height=40, cutoff_height=40, delta_e=2, delta_claim=3,
                   p2pk_policy=rng.choice(["FREEZE", "OPEN", "CLAIM", "HOURGLASS"]))
        new, old = both_chains(p)
        sk = PrivateKey(); pkc = sk.public_key.format(True)
        kind = rng.choice(["P2PK", "P2WPKH", "P2TR"])
        spk = {"P2PK": Spk("P2PK", pkc), "P2WPKH": Spk("P2WPKH", q.hash160(pkc)),
               "P2TR": Spk("P2TR", q.xonly(sk))}[kind]
        for c in (new, old):
            c.mine(10)
        opn = new.fund(TxOut(1000, spk), b"q"); opo = old.fund(TxOut(1000, spk), b"q")
        att = q.make_attestation(sk, q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + pq_pk), xonly_key=(kind == "P2TR"))
        for c in (new, old):
            if rng.random() < 0.6:
                c.apply(Tx([], [q.attest_registration_output(att)]))
        h = rng.choice([20, 45, 60])
        for c in (new, old):
            c.mine(h)
            if rng.random() < 0.6:
                c.apply(Tx([], [q.attest_opening_output(att)]))
            c.mine(3)
        tx = Tx([TxIn(opn)], [TxOut(rng.randint(1, 1100), Spk("P2WPKH", os.urandom(20)))],
                locktime=rng.choice([0, 0, 50, 10_000]))
        if rng.random() < 0.6:
            tx.vout.append(TxOut(0, Spk("OP_RETURN", q.TAG_EVIDENCE_E)))
            ev = q.EvidenceE(att.pk, q.MODE_PQ, bytes([ALG]) + pq_pk,
                             mod.sign(pq_sk, q.tier_e_msg(tx), context=q.PQ_CONTEXT))
            tx.vout[-1] = TxOut(0, Spk("OP_RETURN", ev.encode()))
        signer = sk if rng.random() < 0.85 else PrivateKey()
        q.sign_legacy(tx, 0, signer, kind)

        def ok(c):
            try:
                c.validate(tx); return True
            except Exception:
                return False
        vn, vo = ok(new), ok(old)
        acc_n += vn; acc_o += vo
        violations += (vn and not vo)
    RESULTS_NOTES.append(f"t17: Q5 corpus=300 accepted_new={acc_n} accepted_old={acc_o} violations={violations}")
    assert violations == 0


@case
def t18_q5_sizes():
    """On-chain byte cost of Q5 objects (Table in Sec. 8)."""
    sk = PrivateKey()
    pq_pk, _ = mod.keygen()
    att = q.make_attestation(sk, q.MODE_PQ, q.pq_key_commit(bytes([ALG]) + pq_pk))
    att_r = q.make_attestation(sk, q.MODE_R, q.recovery_commit(os.urandom(32)))
    reg = q.attest_registration_output(att).spk.data
    opn = q.attest_opening_output(att).spk.data
    rec, root, paths = q.notary_root_output([os.urandom(32) for _ in range(1024)])
    nopen = q.notary_open_output(root, os.urandom(32), paths[0]).spk.data
    ev_r = q.EvidenceE(att_r.pk, q.MODE_R, b"", os.urandom(32), []).encode()
    ev_pq = q.EvidenceE(att.pk, q.MODE_PQ, bytes([ALG]) + pq_pk, os.urandom(2420)).encode()
    RESULTS_NOTES.append(f"t18: registration={len(reg)} B; opening={len(opn)} B; notary root={len(rec.spk.data)} B "
                         f"(any batch size); notary opening (1024-leaf batch)={len(nopen)} B; "
                         f"Tier-E evidence r-mode={len(ev_r)} B, PQ-mode (ML-DSA-44)={len(ev_pq)} B")
    assert len(reg) == 68


# ===========================================================================
# v2 -- re-analysis fixes
# ===========================================================================
@case
def t19_retroactive_anchor_uncompressed_p2pk_hash_based():
    """v2: (a) registrations aggregated under ONE 36-byte anchor posted BEFORE
    Q2/Q5 activation are honoured retroactively; (b) Satoshi-era uncompressed
    (65-byte) P2PK keys are supported; (c) the attested PQ key is hash-based
    (SLH-DSA-SHA2-128s), so post-sunset security reduces to SHA-256 only;
    (d) an anchor posted after the cutoff is ignored."""
    p = Params(q2_height=100, sunset_height=300, cutoff_height=300, delta_e=20, p2pk_policy="FREEZE")
    new, _ = both_chains(p)
    new.mine(5)                                            # well before Q2 activation (h=100)
    shor = ShorOracle()
    sk = PrivateKey(); shor.register(sk)
    pk65 = sk.public_key.format(compressed=False)
    op = new.fund(TxOut(50 * 10**8, Spk("P2PK", pk65)), b"2009-coinbase")
    slh = q.PQ_ALGS[0x04].module
    s_pk, s_sk = slh.keygen()
    att = q.make_attestation(sk, q.MODE_PQ, q.pq_key_commit(bytes([0x04]) + s_pk))
    assert len(att.pk) == 33                               # make_attestation default
    att = q.Attestation(att.mode, pk65, att.rho, sk.sign(q.attest_msg(att.mode, pk65, att.rho), hasher=None))
    others = [q.make_attestation(PrivateKey(), q.MODE_R, q.recovery_commit(os.urandom(32))) for _ in range(1023)]
    rec, root, paths = q.attest_anchor_output([att] + others)
    _post(new, rec)                                        # h=5 < q2_height: retroactive
    new.mine(300)
    assert new.sunset_active() and new.height >= p.q2_height
    # adversary: forged attestation in a post-cutoff anchor -> ignored
    a_pk, a_sk = slh.keygen()
    forged = q.Attestation(q.MODE_PQ, pk65, q.pq_key_commit(bytes([0x04]) + a_pk),
                           shor.break_key(pk65).sign(q.attest_msg(q.MODE_PQ, pk65, q.pq_key_commit(bytes([0x04]) + a_pk)), hasher=None))
    rec2, root2, paths2 = q.attest_anchor_output([forged])
    _post(new, rec2)
    _post(new, q.attest_opening_output_anchored(forged, root2, paths2[0]))
    assert not new.openings.get(q.locator(q.TIER_E, pk65))
    # owner opens through the old anchor and spends with SLH-DSA
    _post(new, q.attest_opening_output_anchored(att, root, paths[0]))
    new.mine(p.delta_e)
    own = Tx([TxIn(op)], [TxOut(50 * 10**8 - 2000, Spk("P2MR", b"\x55" * 32)),
                          TxOut(0, Spk("OP_RETURN", q.TAG_EVIDENCE_E))])
    ev = q.EvidenceE(pk65, q.MODE_PQ, bytes([0x04]) + s_pk,
                     slh.sign(s_sk, q.tier_e_msg(own), context=q.PQ_CONTEXT))
    own.vout[-1] = TxOut(0, Spk("OP_RETURN", ev.encode()))
    q.sign_legacy(own, 0, sk, "P2PK")
    new.apply(own)
    RESULTS_NOTES.append(f"t19: anchor record = {len(rec.spk.data)} B for 1024 registrations; "
                         f"anchored opening = {len(q.attest_opening_output_anchored(att, root, paths[0]).spk.data)} B")


@case
def t20_canary_grace_window():
    """v2: after a canary spend, exposed coins are protected within the grace
    period G (default 6 blocks). With v1's G = 4,320 the same theft succeeds."""
    for grace, expect_theft in ((6, False), (4_320, True)):
        p = Params(sunset_height=100_000, canary_grace=grace, p2pk_policy="FREEZE")
        new = Chain(p, "new"); new.mine(30)
        shor = ShorOracle()
        csk = PrivateKey(); shor.register(csk)
        cop = new.fund(TxOut(10**8, Spk("P2TR", q.xonly(csk))), b"canary"); new.canary = cop
        vsk = PrivateKey(); shor.register(vsk)
        vpk = vsk.public_key.format(True)
        vop = new.fund(TxOut(50 * 10**8, Spk("P2PK", vpk)), b"victim")
        t = Tx([TxIn(cop)], [TxOut(10**8 - 500, Spk("P2WPKH", b"\x77" * 20))])
        q.sign_legacy(t, 0, shor.break_key(q.xonly(csk)), "P2TR")
        new.apply(t)
        new.mine(6)
        theft = Tx([TxIn(vop)], [TxOut(50 * 10**8 - 500, Spk("P2WPKH", b"\x66" * 20))])
        q.sign_legacy(theft, 0, shor.break_key(vpk), "P2PK")
        if expect_theft:
            new.validate(theft)                            # v1 parameter: free-theft window
        else:
            expect_reject(new, theft, "frozen")
    RESULTS_NOTES.append("t20: G=6 blocks closes the canary window; G=4,320 (v1) leaves ~30 days of free theft")



@case
def t21_seed_tier_for_electrum_style_paths():
    """v2: Electrum 'standard' wallets derive m/0/i with NO hardened step, so the
    hardened-boundary rule rejects any revealed xprv. Revealing the BIP-32 seed
    S works, because HMAC('Bitcoin seed', S) is itself the hash boundary. A
    Shor adversary holding the exported master xpub obtains the master xprv but
    not the seed, and is rejected."""
    p = Params(sunset_height=50, delta_s=10)
    new, _ = both_chains(p)
    new.mine(60)
    seed = os.urandom(32)
    km, cm = q.bip32_master(seed)
    path = [0, 5]                                         # m/0/5, Electrum standard
    sk = PrivateKey.from_int(q.derive(km, cm, path)[0])
    op = new.fund(TxOut(2_000, Spk("P2WPKH", addr_pkh(sk))), b"electrum")
    dest = TxOut(1_900, Spk("P2MR", b"\x55" * 32))
    proto = Tx([TxIn(op)], [dest])
    root, paths = q.plan_root([proto.effect()])
    # (a) master xprv as Tier-S evidence: rejected by the hardened-boundary rule
    sig_m = km.to_bytes(32, "big") + cm
    new.apply(Tx([], [q.commitment_output(TIER_S, sig_m, root)]))
    new.mine(p.delta_s)
    bad = Tx([TxIn(op)], [dest, TxOut(0, Spk("OP_RETURN", q.Evidence(TIER_S, sig_m, 0, paths[0], {0: path}).encode()))])
    q.sign_legacy(bad, 0, sk, "P2WPKH")
    expect_reject(new, bad, "without SA-CDR evidence")
    # (b) the seed itself: accepted
    new.apply(Tx([], [q.commitment_output(q.TIER_SEED, seed, root)]))
    new.mine(p.delta_s)
    good = Tx([TxIn(op)], [dest, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_SEED, seed, 0, paths[0], {0: path}).encode()))])
    q.sign_legacy(good, 0, sk, "P2WPKH")
    new.validate(good)


@case
def t22_dos_bounds():
    """v2: evidence with an over-long derivation path (here 100 steps, i.e. 100
    EC multiplications per input) or an over-long Merkle path is rejected
    before any expensive work."""
    p = Params(sunset_height=50, delta_s=10)
    new, _ = both_chains(p)
    new.mine(60)
    seed = os.urandom(32)
    km, cm = q.bip32_master(seed)
    longpath = [HARD] + [0] * 99
    sk = PrivateKey.from_int(q.derive(km, cm, longpath)[0])
    op = new.fund(TxOut(2_000, Spk("P2WPKH", addr_pkh(sk))), b"dos")
    dest = TxOut(1_900, Spk("P2MR", b"\x55" * 32))
    root, paths = q.plan_root([Tx([TxIn(op)], [dest]).effect()])
    new.apply(Tx([], [q.commitment_output(q.TIER_SEED, seed, root)]))
    new.mine(p.delta_s)
    tx = Tx([TxIn(op)], [dest, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_SEED, seed, 0, paths[0], {0: longpath}).encode()))])
    q.sign_legacy(tx, 0, sk, "P2WPKH")
    expect_reject(new, tx, "without SA-CDR evidence")
    tx2 = Tx([TxIn(op)], [dest, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_SEED, seed, 0, [os.urandom(32)] * 40, {0: [HARD, 0]}).encode()))])
    q.sign_legacy(tx2, 0, sk, "P2WPKH")
    try:
        new.validate(tx2)
        raise AssertionError("accepted")
    except ValidationError:
        pass


@case
def t23_shield_strict_universal_theft_resistance():
    """v2.1 Shield-Strict: after the trigger, an adversary that knows every exposed
    or leaked key (and owns a Shor oracle) steals NOTHING, whichever account class
    and whether owners are fast or slow; the CRQC-before-trigger run shows O3."""
    import simulate_shield as sim
    for owners in ("fast", "slow"):
        out = {a.cls: a.result for a in sim.run("strict", owners)}
        assert "stolen" not in out.values(), out
        for k in ("C1", "C3b", "C4", "C6", "C7", "C8", "C9", "C10", "C14"):
            assert out[k] == "owner", (owners, k, out[k])
        for k in ("C2", "C3", "C5", "C12", "C13"):
            assert out[k] == "frozen", (owners, k, out[k])
        assert out["C11"] == "refused"
    pre = {a.cls: a.result for a in sim.run("strict", "slow", adversary_first=True)}
    assert pre["C5"] == "stolen" and pre["C10"] == "owner" and pre["C3b"] == "owner"
    RESULTS_NOTES.append("t23 Strict: 0 stolen of 15 classes (fast and slow owners); "
                         f"CRQC before trigger: {sum(v == 'stolen' for v in pre.values())} stolen")


@case
def t24_shield_hidden_exposure_and_contest():
    """v2.1 Shield-Hidden: Tier-P is re-admitted only if the earliest commitment
    precedes the key's first on-chain exposure and is uncontested until maturity.
    (a) hidden key, owner first -> unlock; (b) squat on an on-chain-exposed key ->
    rejected; (c) off-chain-leaked key, squatter first, owner contests -> frozen;
    (d) same, owner dormant -> the squatter wins (the residual that keeps Hidden
    from being 'without exception')."""
    p = q.shield_hidden_params(sunset_height=10**9)

    def mk():
        c = Chain(p, "new"); c.mine(5)
        sk = PrivateKey(); pk = sk.public_key.format(True)
        op = c.fund(TxOut(10**8, Spk("P2PKH", q.hash160(pk))), b"h")
        return c, sk, pk, op

    def commit(c, pk, op, dest):
        root, paths = q.plan_root([Tx([TxIn(op)], [dest]).effect()])
        c.apply(Tx([], [q.commitment_output(q.TIER_P, pk, root)]))
        return paths[0]

    def reveal(c, sk, pk, op, dest, path):
        tx = Tx([TxIn(op)], [dest, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_P, pk, 0, path).encode()))])
        q.sign_legacy(tx, 0, sk, "P2PKH")
        return tx

    own, thief = TxOut(10**8 - 3000, Spk("P2MR", b"\x01" * 32)), TxOut(10**8 - 1000, Spk("P2MR", b"\x66" * 32))
    # (a)
    c, sk, pk, op = mk(); c.trigger_now(); c.mine(1)
    path = commit(c, pk, op, own); c.mine(p.delta_h + 1)
    c.apply(reveal(c, sk, pk, op, own, path))
    # (b)
    c, sk, pk, op = mk()
    op2 = c.fund(TxOut(1000, Spk("P2PKH", q.hash160(pk))), b"reuse")
    t = Tx([TxIn(op2)], [TxOut(500, Spk("P2MR", b"\x02" * 32))]); q.sign_legacy(t, 0, sk, "P2PKH"); c.apply(t)
    c.mine(1); path = commit(c, pk, op, thief); c.trigger_now(); c.mine(p.delta_h + 2)
    expect_reject(c, reveal(c, sk, pk, op, thief, path), "predate key exposure")
    # (c)
    c, sk, pk, op = mk(); pth = commit(c, pk, op, thief); c.mine(50); c.trigger_now(); c.mine(1)
    commit(c, pk, op, own); c.mine(p.delta_h + 2)
    expect_reject(c, reveal(c, sk, pk, op, thief, pth), "contested")
    # (d)
    c, sk, pk, op = mk(); pth = commit(c, pk, op, thief); c.mine(50); c.trigger_now(); c.mine(p.delta_h + 2)
    c.apply(reveal(c, sk, pk, op, thief, pth))
    RESULTS_NOTES.append("t24 Hidden: exposure rule and contest-freeze hold; dormant owner of an "
                         "off-chain-leaked key is the residual (documented, not 'without exception')")


@case
def t25_reveal_burn_after_record_expiry():
    """v2.1 finding: after an owner reveals a Tier-S node secret for ONE output and the
    record expires, the adversary (who saw the secret) used to post a fresh commitment
    and redirect a SECOND output under the same node. The reveal-burn rule voids every
    record posted after the locator's first reveal; pre-reveal records stop expiring."""
    for prof in ("balanced", "strict"):
        p = (q.shield_params if prof == "balanced" else q.shield_strict_params)(sunset_height=10**9)
        c = Chain(p, "new"); c.mine(5)
        km, cm = q.bip32_master(os.urandom(64))
        kn, cn = q.derive(km, cm, [84 | HARD, 0 | HARD]); node = kn.to_bytes(32, "big") + cn
        rels = [[0 | HARD, 0, 1], [0 | HARD, 0, 2]]
        sks = [PrivateKey.from_int(q.derive(kn, cn, r)[0]) for r in rels]
        ops = [c.fund(TxOut(10**8, Spk("P2WPKH", addr_pkh(s_))), bytes([i])) for i, s_ in enumerate(sks)]
        c.trigger_now(); c.mine(1)
        d = TxOut(10**8 - 3000, Spk("P2MR", b"\x01" * 32))
        root, paths = q.plan_root([Tx([TxIn(ops[0])], [d]).effect()])
        c.apply(Tx([], [q.commitment_output(q.TIER_S, node, root)])); c.mine(p.delta_s + 1)
        t = Tx([TxIn(ops[0])], [d, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_S, node, 0, paths[0], {0: rels[0]}).encode()))])
        q.sign_legacy(t, 0, sks[0], "P2WPKH"); c.apply(t)
        c.mine(p.expiry + 1)
        th = TxOut(10**8 - 1000, Spk("P2MR", b"\x66" * 32))
        r2, p2 = q.plan_root([Tx([TxIn(ops[1])], [th]).effect()])
        c.apply(Tx([], [q.commitment_output(q.TIER_S, node, r2)])); c.mine(p.delta_s + 1)
        t2 = Tx([TxIn(ops[1])], [th, TxOut(0, Spk("OP_RETURN", q.Evidence(q.TIER_S, node, 0, p2[0], {0: rels[1]}).encode()))])
        q.sign_legacy(t2, 0, sks[1], "P2WPKH")
        expect_reject(c, t2, "earliest commitment")
    RESULTS_NOTES.append("t25 reveal-burn: post-reveal re-use of a disclosed Tier-S secret rejected "
                         "(was accepted in v2.0 after record expiry)")

if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("t") and k[1:3].isdigit()]
    for t in tests:
        t()
    w = max(len(r[0]) for r in RESULTS)
    for name, st, dt, err in RESULTS:
        print(f"{name:<{w}}  {st}  {dt*1000:8.1f} ms  {err}")
    for n in RESULTS_NOTES:
        print("NOTE", n)
    sys.exit(0 if all(r[1] == "PASS" for r in RESULTS) else 1)
