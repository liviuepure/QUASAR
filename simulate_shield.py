#!/usr/bin/env python3
"""
QUASAR-Shield (v2.1) -- universal theft-resistance simulation.

One chain holds a representative output of every account class, historical and new.
Owners take the pre-trigger actions available to them (Shield-0: aggregated hidden
attestations, notarisation). An idealised quantum adversary (ShorOracle: discrete log
of every key it has ever seen, on-chain or OFF-chain) attacks every output with every
strategy in the model:
  A1  plain ECC spend with the Shor-recovered key
  A2  Tier-P squatting with every hash-locked key it knows, committed BEFORE the trigger
  A3  forged Tier-E attestation (anchor + opening) registered after the cutoff
  A5  forged PQ signature on P2MR outputs
  A6  Tier-S forgery with a Shor-recovered account xprv (leaked xpub, non-hardened path)
Owner behaviour:  fast  = acts at the trigger, before any adversary path matures
                  slow  = acts only after EVERY adversary path has matured and been tried
                  dormant owners never act.
Profiles:  balanced (Tier-P open), strict (no leakable evidence), hidden (strict +
exposure-aware, contest-freezing Tier-P). A last run lets the adversary act BEFORE the
trigger (temporal obstruction O3).

Output: results/shield_simulation.csv
Author: Liviu Ionut Epure <liviu@qorechain.io>
"""
import csv
import os
import sys

from coincurve import PrivateKey

import quasar_ref as q
from quasar_ref import (Chain, Spk, Tx, TxIn, TxOut, ValidationError, ShorOracle,
                        TIER_P, TIER_S, HARD)

SLH = q.PQ_ALGS[0x04].module
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
STEAL = Spk("P2MR", b"\x66" * 32)       # adversary pays itself in a PQ output (allowed by every profile)


def post(c, *outs):
    c.apply(Tx([], list(outs)))


def ok(c, tx):
    try:
        c.apply(tx)
        return True
    except ValidationError:
        return False


class Acct:
    def __init__(self, cls, desc, kind, plan, known_to_adv):
        self.cls, self.desc, self.kind, self.plan = cls, desc, kind, plan
        # the adversary can run Shor only on keys it knows: P2PK and P2TR output keys are
        # on-chain by construction; others only if exposed on-chain or leaked off-chain
        self.known = known_to_adv or kind in ("P2PK", "P2TR")
        self.op = None; self.value = 10**8; self.sk = None; self.pk = None
        self.x = {}; self.result = None


def build(c, shor):
    A = []

    def fund(a, spk, v=10**8):
        a.value = v; a.op = c.fund(TxOut(v, spk), a.cls.encode()); A.append(a); return a

    def regE(a):                                    # Shield-0 hidden registration (recovery mode)
        r = os.urandom(32)
        if len(a.pk) == 65:
            att = q.Attestation(q.MODE_R, a.pk, q.recovery_commit(r),
                                a.sk.sign(q.attest_msg(q.MODE_R, a.pk, q.recovery_commit(r)), hasher=None))
        else:
            att = q.make_attestation(a.sk, q.MODE_R, q.recovery_commit(r))
        a.x.update(r=r, att=att)

    def ecc(a, compressed=True):
        a.sk = PrivateKey(); shor.register(a.sk); a.pk = a.sk.public_key.format(compressed)

    a = Acct("C1", "P2PK (uncompressed), non-HD, registered pre-trigger", "P2PK", "tierE", True)
    ecc(a, False); regE(a); fund(a, Spk("P2PK", a.pk), 50 * 10**8)
    a = Acct("C2", "P2PK, non-HD, dormant owner", "P2PK", "none", True)
    ecc(a, False); fund(a, Spk("P2PK", a.pk), 50 * 10**8)
    a = Acct("C3", "P2PKH never spent (key hidden), non-HD, unregistered", "P2PKH", "tierP", False)
    ecc(a); fund(a, Spk("P2PKH", q.hash160(a.pk)))
    a = Acct("C3b", "P2PKH never spent (key hidden), non-HD, registered", "P2PKH", "tierE", False)
    ecc(a); regE(a); fund(a, Spk("P2PKH", q.hash160(a.pk)))
    a = Acct("C4", "P2PKH reused (exposed), non-HD, registered", "P2PKH", "tierE", True)
    ecc(a); regE(a); fund(a, Spk("P2PKH", q.hash160(a.pk))); a.x["expose"] = True
    a = Acct("C5", "P2PKH reused (exposed), non-HD, dormant", "P2PKH", "none", True)
    ecc(a); fund(a, Spk("P2PKH", q.hash160(a.pk))); a.x["expose"] = True

    def hd(a, purpose, rel, kind):
        seed = os.urandom(64); km, cm = q.bip32_master(seed)
        kn, cn = q.derive(km, cm, [purpose | HARD, 0 | HARD])
        ka, ca = q.derive(kn, cn, [rel[0]])                    # account node (xpub leaked)
        a.sk = PrivateKey.from_int(q.derive(kn, cn, rel)[0]); shor.register(a.sk)
        a.pk = a.sk.public_key.format(True)
        a.x.update(node=kn.to_bytes(32, "big") + cn, rel=rel,
                   acct=ka.to_bytes(32, "big") + ca, acct_rel=rel[1:])
        return fund(a, Spk(kind, q.hash160(a.pk)))

    a = hd(Acct("C6", "P2WPKH reused, BIP-84 HD, account xpub leaked", "P2WPKH", "tierS", True),
           84, [0 | HARD, 0, 3], "P2WPKH"); a.x["expose"] = True
    a = hd(Acct("C14", "P2WPKH UNUSED, BIP-84 HD, account xpub leaked", "P2WPKH", "tierS", True),
           84, [0 | HARD, 0, 7], "P2WPKH")

    a = Acct("C7", "P2TR BIP-86 key path (output key exposed), HD", "P2TR", "tierS", False)
    seed = os.urandom(64); km, cm = q.bip32_master(seed)
    kn, cn = q.derive(km, cm, [86 | HARD, 0 | HARD]); rel = [0 | HARD, 0, 1]
    sk = PrivateKey.from_int(q.derive(kn, cn, rel)[0])
    qx, _ = q.taproot_tweak_pub(q.xonly(sk), b"")
    a.sk = q.taproot_tweak_priv(sk, b""); shor.register(a.sk); a.pk = qx
    a.x.update(node=kn.to_bytes(32, "big") + cn, rel=rel); fund(a, Spk("P2TR", qx))

    a = Acct("C8", "Electrum standard m/0/i, reused, master xpub leaked", "P2PKH", "seed", True)
    seed = os.urandom(32); km, cm = q.bip32_master(seed)
    a.sk = PrivateKey.from_int(q.derive(km, cm, [0, 9])[0]); shor.register(a.sk)
    a.pk = a.sk.public_key.format(True)
    a.x.update(seed=seed, rel=[0, 9], acct=km.to_bytes(32, "big") + cm, acct_rel=[0, 9], expose=True)
    fund(a, Spk("P2PKH", q.hash160(a.pk)))

    a = Acct("C9", "pre-signed time-locked will, notarised pre-trigger", "P2WPKH", "notary", False)
    ecc(a); fund(a, Spk("P2WPKH", q.hash160(a.pk)))
    will = Tx([TxIn(a.op)], [TxOut(a.value - 2000, Spk("P2WPKH", b"\x48" * 20))], locktime=60)
    q.sign_legacy(will, 0, a.sk, "P2WPKH")
    rec, root, paths = q.notary_root_output([will.wtxid()] + [os.urandom(32) for _ in range(63)])
    a.x.update(will=will, rec=rec, root=root, path=paths[0])

    a = Acct("C10", "new coins: P2MR, SLH-DSA primary + backup leaf", "P2MR", "pq", False)
    s1, k1 = SLH.keygen(); s2, _ = SLH.keygen()
    leaves = [(q.LV_PQ, q.pq_leaf_script(0x04, s1)), (q.LV_PQ, q.pq_leaf_script(0x04, s2))]
    spk, ctrls = q.p2mr_output(leaves)
    a.x.update(leaf=leaves[0], ctrl=ctrls[0], pq_sk=k1); fund(a, spk)

    a = Acct("C12", "P2PKH key hidden on-chain, LEAKED off-chain (signed msg), dormant", "P2PKH", "none", True)
    ecc(a); fund(a, Spk("P2PKH", q.hash160(a.pk)))
    a = Acct("C13", "P2PKH key hidden on-chain, LEAKED off-chain, owner uses Tier-P", "P2PKH", "tierP", True)
    ecc(a); fund(a, Spk("P2PKH", q.hash160(a.pk)))
    return A


def expose_on_chain(c, accts):
    """Reused addresses: a past spend from the same key revealed it on-chain."""
    for a in accts:
        if a.x.get("expose"):
            op = c.fund(TxOut(1000, Spk(a.kind, q.hash160(a.pk))), b"reuse" + a.cls.encode())
            t = Tx([TxIn(op)], [TxOut(500, Spk("P2WPKH", b"\x11" * 20))])
            q.sign_legacy(t, 0, a.sk, a.kind); c.apply(t)


# ---------------------------------------------------------------- owners ---
def dest(a):
    return TxOut(a.value - 3000, Spk("P2MR", os.urandom(32)))


def owner_prepare(c, a):
    if a.plan in ("none", "pq"):
        return
    if a.plan == "notary":
        post(c, q.notary_open_output(a.x["root"], a.x["will"].wtxid(), a.x["path"])); return
    proto = Tx([TxIn(a.op)], [dest(a)]); root, paths = q.plan_root([proto.effect()])
    a.x["proto"], a.x["ppath"] = proto, paths[0]
    if a.plan == "tierE":
        att, r = a.x["att"], a.x["r"]
        post(c, q.attest_opening_output_anchored(att, a.x["anchor_root"], a.x["anchor_path"],
                                                 q.tagged_hash("QUASAR/CommitR", r + root)))
        return
    tier, sigma = {"tierP": (TIER_P, a.pk), "tierS": (TIER_S, a.x.get("node")),
                   "seed": (q.TIER_SEED, a.x.get("seed"))}[a.plan]
    a.x["tier"], a.x["sigma"] = tier, sigma
    post(c, q.commitment_output(tier, sigma, root))


def owner_finish(c, a):
    if a.result is not None:
        return
    if a.plan == "none":
        tx = Tx([TxIn(a.op)], [dest(a)]); q.sign_legacy(tx, 0, a.sk, a.kind)
    elif a.plan == "pq":
        tx = Tx([TxIn(a.op)], [dest(a)])
        lh = q.leaf_hash(*a.x["leaf"])
        tx.vin[0].auth = {"stack": [q.pq_sign(0x04, a.x["pq_sk"], tx, 0, lh)],
                          "script": a.x["leaf"][1], "control": a.x["ctrl"]}
    elif a.plan == "notary":
        tx = a.x["will"]
    elif a.plan == "tierE":
        proto = a.x["proto"]
        tx = Tx([TxIn(a.op)], list(proto.vout) + [TxOut(0, Spk("OP_RETURN", q.EvidenceE(
            a.x["att"].pk, q.MODE_R, b"", a.x["r"], a.x["ppath"]).encode()))])
        q.sign_legacy(tx, 0, a.sk, a.kind)
    else:
        proto = a.x["proto"]
        pm = {0: a.x["rel"]} if a.plan in ("tierS", "seed") else {}
        tx = Tx([TxIn(a.op)], list(proto.vout) + [TxOut(0, Spk("OP_RETURN", q.Evidence(
            a.x["tier"], a.x["sigma"], 0, a.x["ppath"], pm).encode()))])
        q.sign_legacy(tx, 0, a.sk, a.kind)
    if ok(c, tx):
        a.result = "owner"


# ------------------------------------------------------------- adversary ---
def adv_tx(a):
    return Tx([TxIn(a.op)], [TxOut(a.value - 1000, STEAL)])


def adv_squat(c, a):
    """A2 / A6 commitments, posted before the trigger (earliest-wins head start)."""
    if not a.known or a.kind not in ("P2PKH", "P2WPKH"):
        return
    root, paths = q.plan_root([adv_tx(a).effect()])
    post(c, q.commitment_output(TIER_P, a.pk, root)); a.x["squatP"] = paths[0]
    if "acct" in a.x:                                     # Shor on the leaked account xpub
        post(c, q.commitment_output(TIER_S, a.x["acct"], root)); a.x["squatS"] = paths[0]


def adv_learn(c, A):
    """Openings reveal the owner's key: the adversary now knows it and front-runs with a
    fresh Tier-P squat and a forged Tier-E opening (both post-exposure)."""
    for a in A:
        if a.plan == "tierE" and a.result is None and not a.known:
            a.known = True
            adv_squat(c, a); adv_prepare(c, a)


def adv_prepare(c, a):
    """A3: forged post-cutoff attestation (anchor + opening) for every ECC output."""
    if a.kind == "P2MR" or a.result is not None or "forgedE" in a.x or a.op is None or not a.known:
        return
    key = a.sk                                            # = shor.break_key(pk) for known keys
    r = os.urandom(32)
    msg = q.attest_msg(q.MODE_R, a.pk, q.recovery_commit(r))
    sig = key.sign_schnorr(msg) if len(a.pk) == 32 else key.sign(msg, hasher=None)
    att = q.Attestation(q.MODE_R, a.pk, q.recovery_commit(r), sig)
    rec, root, paths = q.attest_anchor_output([att]); post(c, rec)
    proot, ppaths = q.plan_root([adv_tx(a).effect()])
    post(c, q.attest_opening_output_anchored(att, root, paths[0], q.tagged_hash("QUASAR/CommitR", r + proot)))
    a.x["forgedE"] = (att, r, ppaths[0])


def adv_finish(c, a, shor):
    if a.result is not None or a.op is None:
        return
    if a.kind == "P2MR":                                   # A5: forged PQ signature
        s_pk, s_sk = SLH.keygen(); tx = adv_tx(a); lh = q.leaf_hash(*a.x["leaf"])
        tx.vin[0].auth = {"stack": [q.pq_sign(0x04, s_sk, tx, 0, lh)], "script": a.x["leaf"][1],
                          "control": a.x["ctrl"]}
        if ok(c, tx):
            a.result = "stolen"
        return
    if not a.known:
        return                                             # no public key, nothing to break
    key = shor.break_key(a.pk) if a.kind != "P2TR" else a.sk
    tries = [adv_tx(a)]                                    # A1
    if "squatP" in a.x:                                    # A2
        tries.append(Tx([TxIn(a.op)], [TxOut(a.value - 1000, STEAL), TxOut(0, Spk("OP_RETURN",
                     q.Evidence(TIER_P, a.pk, 0, a.x["squatP"]).encode()))]))
    if "squatS" in a.x:                                    # A6
        tries.append(Tx([TxIn(a.op)], [TxOut(a.value - 1000, STEAL), TxOut(0, Spk("OP_RETURN",
                     q.Evidence(TIER_S, a.x["acct"], 0, a.x["squatS"], {0: a.x["acct_rel"]}).encode()))]))
    if "forgedE" in a.x:                                   # A3
        att, r, pp = a.x["forgedE"]
        tries.append(Tx([TxIn(a.op)], [TxOut(a.value - 1000, STEAL), TxOut(0, Spk("OP_RETURN",
                     q.EvidenceE(att.pk, q.MODE_R, b"", r, pp).encode()))]))
    for tx in tries:
        q.sign_legacy(tx, 0, key, a.kind)
        if ok(c, tx):
            a.result = "stolen"; return


# ------------------------------------------------------------------- run ---
PROFILES = {"balanced": lambda: q.shield_params(sunset_height=10**9),
            "strict": lambda: q.shield_strict_params(sunset_height=10**9),
            "hidden": lambda: q.shield_hidden_params(sunset_height=10**9)}


def run(profile, owners, adversary_first=False):
    p = PROFILES[profile](); c = Chain(p, "new"); c.mine(5)
    shor = ShorOracle(); A = build(c, shor); expose_on_chain(c, A)
    regs = [a for a in A if "att" in a.x]
    rec, root, paths = q.attest_anchor_output([a.x["att"] for a in regs] +
                                              [q.make_attestation(PrivateKey(), q.MODE_R, os.urandom(32))
                                               for _ in range(30)])
    post(c, rec)                                           # Shield-0: one 36-byte anchor
    for i, a in enumerate(regs):
        a.x.update(anchor_root=root, anchor_path=paths[i])
    for a in A:
        if a.plan == "notary":
            post(c, a.x["rec"])
    c.mine(20)
    for a in A:
        adv_squat(c, a)                                    # long before the trigger
    c.mine(500)
    M = max(p.delta_s, p.delta_h if p.tierp_hidden else p.delta_p, p.delta_e) + 2
    if adversary_first:                                    # CRQC before the trigger (O3)
        for a in A:
            adv_finish(c, a, shor)
    c.trigger_now(); c.mine(1)
    # C11: a NEW ECC-locked output after the trigger (refused by Strict/Hidden)
    c11 = Acct("C11", "new ECC (P2WPKH) output created after the trigger", "P2WPKH", "tierP", False)
    c11.sk = PrivateKey(); shor.register(c11.sk); c11.pk = c11.sk.public_key.format(True)
    try:
        c.validate(Tx([], [TxOut(10**8, Spk("P2WPKH", q.hash160(c11.pk)))]))
        c11.op = c.fund(TxOut(10**8, Spk("P2WPKH", q.hash160(c11.pk))), b"C11")
    except ValidationError:
        c11.result = "refused"
    A.append(c11)
    if owners == "fast":
        for a in A:
            if a.result is None:
                owner_prepare(c, a)
        for a in A:
            adv_prepare(c, a)
        adv_learn(c, A)
        c.mine(M)
        for a in A:
            owner_finish(c, a)
        for a in A:
            adv_finish(c, a, shor)
    else:                                                  # slow: adversary fully first
        for a in A:
            adv_prepare(c, a)
        c.mine(M)
        for a in A:
            adv_finish(c, a, shor)
        for a in A:
            if a.result is None:
                owner_prepare(c, a)
        adv_learn(c, A)
        c.mine(M)
        for a in A:
            owner_finish(c, a)
        for a in A:
            adv_finish(c, a, shor)                         # retry after the owners' reveals
    for a in A:
        if a.result is None:
            a.result = "frozen"
    return A


RUNS = [("balanced", "fast", False), ("balanced", "slow", False),
        ("strict", "fast", False), ("strict", "slow", False),
        ("hidden", "fast", False), ("hidden", "slow", False),
        ("strict", "slow", True)]


def main():
    os.makedirs(OUT, exist_ok=True)
    rows = []
    for prof, own, advf in RUNS:
        tag = f"{prof}/{own}" + ("/CRQC-before-trigger" if advf else "")
        for a in run(prof, own, advf):
            rows.append([prof, own, int(advf), a.cls, a.desc, a.result])
        sub = [r for r in rows if r[0] == prof and r[1] == own and r[2] == int(advf)]
        print(f"{tag:<34} stolen={sum(r[5]=='stolen' for r in sub):2d} owner={sum(r[5]=='owner' for r in sub):2d} "
              f"frozen={sum(r[5]=='frozen' for r in sub):2d} refused={sum(r[5]=='refused' for r in sub):d}  "
              f"stolen: {','.join(r[3] for r in sub if r[5]=='stolen') or '-'}")
    with open(os.path.join(OUT, "shield_simulation.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["profile", "owners", "crqc_before_trigger", "class", "description", "outcome"])
        w.writerows(rows)
    bad = [r for r in rows if r[0] == "strict" and r[2] == 0 and r[5] == "stolen"]
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
