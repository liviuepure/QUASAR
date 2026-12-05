#!/usr/bin/env python3
"""
QUASAR reference model -- Quantum-safe Upgrade via Additive Soft-fork Restrictions.

Executable specification of the consensus rules proposed in
  L. I. Epure, "QUASAR: A Soft-Fork-Only Post-Quantum Migration Framework
  for Bitcoin" (2026).

The model is deliberately small and readable, not a node implementation.
It contains:
  * Q1  -- PQ-tapscript (leaf version 0xC2) with OP_CHECKSIGPQ /
           OP_CHECKSIGPQVERIFY / OP_CHECKSIGPQADD and algorithm agility,
           P2MR outputs (witness v2, BIP-360 style, no key path) and
           Quantum-Ready Taproot (P2TR with a hidden PQ leaf).
  * Q2  -- SA-CDR: Secret-Anchored Commit-Delay-Reveal with evidence tiers
           Tier-P (opening of a hash commitment: pk / script / taproot
           internal key) and Tier-S (hardened BIP-32 ancestor secret).
  * Q3  -- Legacy-signature sunset with policy for unrescuable outputs
           (OPEN / FREEZE / HOURGLASS / CLAIM) and a Quantum-Canary trigger.
  * Q5  -- Legacy & immutable wallets: hidden pre-cutoff ECC attestations
           (Tier-E, PQ-key or recovery-code mode, opening/override window)
           and wtxid notarisation of pre-signed transactions.
  * Two validity predicates, V_old (pre-QUASAR node) and V_new (QUASAR
    node), so that the soft-fork property V_new => V_old can be tested
    differentially (see test_quasar.py).

A quantum adversary is modelled by ShorOracle, which returns the discrete
logarithm of any secp256k1 public key generated in the simulation.

Author: Liviu Ionut Epure <liviu@qorechain.io>   License: MIT
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from coincurve import PrivateKey, PublicKey, PublicKeyXOnly

import pqcrypto.sign.ml_dsa_44 as _mldsa44
import pqcrypto.sign.ml_dsa_65 as _mldsa65
import pqcrypto.sign.slh_dsa_sha2_128s as _slh128s

# ---------------------------------------------------------------------------
# Constants and parameters
# ---------------------------------------------------------------------------
N_SECP = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

LV_TAPSCRIPT = 0xC0          # BIP-342 leaf version
LV_PQ = 0xC2                 # QUASAR PQ-tapscript leaf version (even, unused)

OP_0, OP_1 = 0x00, 0x51
OP_PUSHDATA1, OP_PUSHDATA2 = 0x4C, 0x4D
OP_NUMEQUAL = 0x9C
OP_CHECKSIG, OP_CHECKSIGVERIFY = 0xAC, 0xAD
OP_CHECKSIGPQ, OP_CHECKSIGPQVERIFY, OP_CHECKSIGPQADD = 0xBB, 0xBC, 0xBD  # ex-OP_SUCCESS

TAG_COMMIT_RECORD = b"QSR1"   # OP_RETURN prefix of an SA-CDR commitment
TAG_EVIDENCE = b"QSR2"        # OP_RETURN prefix of an SA-CDR evidence blob

TIER_0, TIER_P, TIER_S, TIER_E = 0, 1, 2, 4   # evidence tiers (0 = no secret: CLAIM)
TIER_SEED = 5                 # v2: sigma = BIP-32 seed S; HMAC("Bitcoin seed", S) is the hash boundary
MAX_DERIV_STEPS = 8           # v2 DoS bound: derivation steps per covered input
MAX_MERKLE_DEPTH = 32         # v2 DoS bound: plan / notary / anchor path length

TAG_ATTEST_RECORD = b"QSR5"   # Q5: hidden attestation registration  Loc || T
TAG_NOTARY_ROOT = b"QSR6"     # Q5: notarisation Merkle root of wtxids
TAG_NOTARY_OPEN = b"QSR7"     # Q5: opening of a notarised wtxid
TAG_ATTEST_OPEN = b"QSR8"     # Q5: opening of an attestation (+ plan commitment)
TAG_EVIDENCE_E = b"QSR9"      # Q5: Tier-E spend evidence
TAG_ATTEST_ANCHOR = b"QSRA"   # v2: aggregated anchor = Merkle root of many (Loc||T) leaves
MODE_PQ, MODE_R = 1, 2        # Tier-E modes: bind a PQ key / a hash recovery code

SCHNORR_COST = 50             # BIP-342 per-signature validation weight
MAX_PQ_ELEMENT = 8192         # stack-element limit inside PQ-tapscript


@dataclass(frozen=True)
class PQAlg:
    alg_id: int
    name: str
    module: object
    cost: int                 # validation-weight units charged per check


# Validation-weight cost c_alg = ceil(50 * t_alg / t_schnorr) calibrated with
# bench_verify.py (PQClean portable C, Xeon 2.1 GHz); see paper, Table 7.
PQ_ALGS: Dict[int, PQAlg] = {
    0x01: PQAlg(0x01, "ML-DSA-44", _mldsa44, 200),
    0x02: PQAlg(0x02, "ML-DSA-65", _mldsa65, 320),
    0x04: PQAlg(0x04, "SLH-DSA-SHA2-128s", _slh128s, 460),
}
PQ_CONTEXT = b"BTC/QUASAR/v1"  # FIPS 204/205 context string (domain separation)


@dataclass
class Params:
    delta_s: int = 144        # Tier-S maturity (blocks)
    delta_p: int = 2016       # Tier-P maturity (blocks)
    expiry: int = 8_064       # commitment-record lifetime (blocks, = 4*delta_p)
    q1_height: int = 10       # activation of Q1 (P2MR + PQ-tapscript)
    q2_height: int = 20       # activation of Q2 (SA-CDR registry)
    sunset_height: int = 10_000   # scheduled sunset of ECC authorisation
    canary_grace: int = 6     # v2: sunset = min(sunset, canary_spend + grace); a long
                              # grace (v1: 4,320) would be a free-theft window
    registration_epoch: int = 0   # v2: Q5 anchors/registrations count from this height,
                                  # retroactively, even before Q2/Q5 activation
    p2pk_policy: str = "FREEZE"   # OPEN | FREEZE | HOURGLASS | CLAIM
    hourglass_sats_per_block: int = 100 * 10**8
    cutoff_height: Optional[int] = None   # Q5 attestation/notary cutoff (default = sunset)
    delta_e: int = 1_008      # Q5 attestation-opening maturity (1 week override window)
    delta_claim: int = 52_560 # CLAIM policy: public claim delay for P2PK (1 year)
    shield_strict: bool = False   # Shield-Strict: after the trigger, only NON-LEAKABLE
                                  # evidence unlocks (PQ sig, seed/hardened secret,
                                  # pre-trigger attestation, notarisation); Tier-P/Tier-0
                                  # disabled; no new ECC outputs may be created
    tierp_hidden: bool = False    # Shield-Hidden: re-admit Tier-P under Strict only if the
                                  # earliest commitment PRECEDES the first on-chain exposure
                                  # of the key and is UNCONTESTED until maturity
    delta_h: int = 4_032          # Shield-Hidden Tier-P maturity (4 weeks), counted from
                                  # max(commitment height, trigger height)


def shield_params(**kw) -> "Params":
    """QUASAR-Shield preset: armed default-deny lockdown with hash-only unlock
    paths and short delays (maturity counted from the trigger)."""
    base = dict(delta_s=18, delta_p=144, delta_e=144, expiry=2_016, canary_grace=0,
                p2pk_policy="FREEZE", q1_height=0, q2_height=0, registration_epoch=0)
    base.update(kw)
    return Params(**base)


def shield_strict_params(**kw) -> "Params":
    """Shield-Strict: provably zero theft after the trigger (no leakable evidence)."""
    return shield_params(**dict(dict(shield_strict=True), **kw))


def shield_hidden_params(**kw) -> "Params":
    """Shield-Hidden: Strict + exposure-aware, contest-freezing Tier-P (4-week delay)."""
    return shield_params(**dict(dict(shield_strict=True, tierp_hidden=True, delta_h=4_032,
                                     expiry=16_128), **kw))


def exposure_keys(pk: bytes) -> List[bytes]:
    """Canonical exposure identifiers of a key: hash160 of BOTH SEC encodings of a
    full point (an attacker converts freely), hash160 of an x-only key, and for a
    64-byte Tier-P P2TR sigma (P_x || merkle_root) the internal key P_x."""
    try:
        if len(pk) in (33, 65):
            P = PublicKey(pk)
            return [hash160(P.format(True)), hash160(P.format(False))]
    except Exception:
        return []
    if len(pk) == 32:
        return [hash160(pk)]
    if len(pk) == 64:
        return [hash160(pk[:32])]
    return []


# ---------------------------------------------------------------------------
# Hash helpers
# ---------------------------------------------------------------------------
def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", sha256(b)).digest()


def ser_compact(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push(data: bytes) -> bytes:
    n = len(data)
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data


def ser_auth(auth: dict) -> bytes:
    out = b""
    for k in sorted(auth):
        v = auth[k]
        items = v if isinstance(v, list) else [v]
        out += k.encode() + ser_compact(len(items))
        for it in items:
            out += ser_compact(len(it)) + it
    return out


def tlv(*fields: bytes) -> bytes:
    return b"".join(struct.pack("<H", len(f)) + f for f in fields)


def untlv(b: bytes) -> List[bytes]:
    out, i = [], 0
    while i < len(b):
        n = struct.unpack("<H", b[i:i + 2])[0]
        out.append(b[i + 2:i + 2 + n]); i += 2 + n
    return out


# ---------------------------------------------------------------------------
# Transactions (simplified, but with the commitment structure that matters)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Spk:
    kind: str          # P2PK | P2PKH | P2WPKH | P2TR | P2MR | OP_RETURN
    data: bytes

    def ser(self) -> bytes:
        return self.kind.encode() + b":" + self.data


@dataclass
class TxOut:
    value: int
    spk: Spk


@dataclass
class TxIn:
    prevout: Tuple[bytes, int]
    auth: dict = field(default_factory=dict)   # scriptSig / witness model


@dataclass
class Tx:
    vin: List[TxIn]
    vout: List[TxOut]
    locktime: int = 0         # absolute height lock (old consensus rule)

    def skeleton(self) -> bytes:
        """Serialisation committed to by every signature (no auth data)."""
        b = ser_compact(len(self.vin))
        for i in self.vin:
            b += i.prevout[0] + struct.pack("<I", i.prevout[1])
        b += ser_compact(len(self.vout))
        for o in self.vout:
            s = o.spk.ser()
            b += struct.pack("<q", o.value) + ser_compact(len(s)) + s
        return b + struct.pack("<I", self.locktime)

    def txid(self) -> bytes:
        return sha256(sha256(self.skeleton()))

    def wtxid(self) -> bytes:
        """Commits to the skeleton AND all authorisation data (signatures)."""
        return sha256(sha256(self.skeleton() + b"".join(ser_auth(i.auth) for i in self.vin)))

    def sighash(self, idx: int, ext: bytes = b"") -> bytes:
        return tagged_hash("QUASAR/SigMsg", self.skeleton() + struct.pack("<I", idx) + ext)

    def effect(self) -> bytes:
        """Economic effect of a reveal: inputs and all non-evidence outputs.
        Excluding evidence outputs breaks the commit->reveal circularity."""
        ins = sorted(i.prevout[0] + struct.pack("<I", i.prevout[1]) for i in self.vin)
        outs = [struct.pack("<q", o.value) + o.spk.ser() for o in self.vout
                if not (o.spk.kind == "OP_RETURN" and o.spk.data.startswith((TAG_EVIDENCE, TAG_EVIDENCE_E)))]
        return tagged_hash("QUASAR/Effect", b"".join(ins) + b"|" + b"".join(outs))


# ---------------------------------------------------------------------------
# Keys, Taproot, P2MR
# ---------------------------------------------------------------------------
def xonly(sk: PrivateKey) -> bytes:
    return sk.public_key_xonly.format()


def taproot_tweak_pub(p_x: bytes, merkle_root: bytes) -> Tuple[bytes, int]:
    t = tagged_hash("TapTweak", p_x + merkle_root)
    q = PublicKey.combine_keys([PublicKey(b"\x02" + p_x), PublicKey.from_secret(t)])
    c = q.format(compressed=True)
    return c[1:], c[0] & 1


def taproot_tweak_priv(sk: PrivateKey, merkle_root: bytes) -> PrivateKey:
    k = sk.to_int()
    if sk.public_key.format()[0] == 3:
        k = N_SECP - k
    t = int.from_bytes(tagged_hash("TapTweak", xonly(sk) + merkle_root), "big")
    return PrivateKey.from_int((k + t) % N_SECP)


def leaf_hash(version: int, script: bytes) -> bytes:
    return tagged_hash("TapLeaf", bytes([version]) + ser_compact(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def merkle_root_and_paths(leaves: List[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Balanced Merkle tree (BIP-341 branch hashing); returns root and the
    sibling path for each leaf."""
    paths = [[] for _ in leaves]
    level = [(h, [i]) for i, h in enumerate(leaves)]
    while len(level) > 1:
        nxt = []
        for j in range(0, len(level), 2):
            if j + 1 == len(level):
                nxt.append(level[j])
                continue
            (ha, ia), (hb, ib) = level[j], level[j + 1]
            for i in ia:
                paths[i].append(hb)
            for i in ib:
                paths[i].append(ha)
            nxt.append((branch_hash(ha, hb), ia + ib))
        level = nxt
    return level[0][0], paths


def compute_root(k: bytes, path: List[bytes]) -> bytes:
    for e in path:
        k = branch_hash(k, e)
    return k


def pq_leaf_script(alg_id: int, pq_pk: bytes) -> bytes:
    """<alg||pk> OP_CHECKSIGPQ"""
    return push(bytes([alg_id]) + pq_pk) + bytes([OP_CHECKSIGPQ])


def hybrid_leaf_script(schnorr_x: bytes, alg_id: int, pq_pk: bytes) -> bytes:
    """<x> OP_CHECKSIGVERIFY <alg||pk> OP_CHECKSIGPQ  (AND-combiner)"""
    return push(schnorr_x) + bytes([OP_CHECKSIGVERIFY]) + pq_leaf_script(alg_id, pq_pk)


# ---------------------------------------------------------------------------
# PQ-tapscript interpreter (leaf version 0xC2)
# ---------------------------------------------------------------------------
class ScriptError(Exception):
    pass


def parse_script(script: bytes) -> List:
    ops, i = [], 0
    while i < len(script):
        op = script[i]
        i += 1
        if 0 < op < OP_PUSHDATA1:
            ops.append(script[i:i + op]); i += op
        elif op == OP_PUSHDATA1:
            n = script[i]; ops.append(script[i + 1:i + 1 + n]); i += 1 + n
        elif op == OP_PUSHDATA2:
            n = struct.unpack("<H", script[i:i + 2])[0]
            ops.append(script[i + 2:i + 2 + n]); i += 2 + n
        else:
            ops.append(op)
    return ops


def _cast_num(b: bytes) -> int:
    return int.from_bytes(b, "little") if b else 0


def eval_pq_tapscript(script: bytes, stack: List[bytes], tx: Tx, idx: int,
                      leafhash: bytes, budget: int) -> bool:
    for el in stack:
        if len(el) > MAX_PQ_ELEMENT:
            raise ScriptError("stack element too large")
    st = list(stack)
    for op in parse_script(script):
        if isinstance(op, bytes):
            if len(op) > MAX_PQ_ELEMENT:
                raise ScriptError("push too large")
            st.append(op); continue
        if op == OP_0:
            st.append(b""); continue
        if OP_1 <= op <= 0x60:
            st.append(bytes([op - 0x50])); continue
        if op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):        # BIP-340 Schnorr
            pk, sig = st.pop(), st.pop()
            ok = False
            if sig:
                budget -= SCHNORR_COST
                if budget < 0:
                    raise ScriptError("validation weight budget exceeded")
                msg = tx.sighash(idx, leafhash + b"\x00")
                ok = len(pk) == 32 and PublicKeyXOnly(pk).verify(sig, msg)
                if not ok:
                    raise ScriptError("non-empty invalid Schnorr signature")
            if op == OP_CHECKSIGVERIFY:
                if not ok:
                    raise ScriptError("CHECKSIGVERIFY failed")
            else:
                st.append(b"\x01" if ok else b"")
            continue
        if op in (OP_CHECKSIGPQ, OP_CHECKSIGPQVERIFY, OP_CHECKSIGPQADD):
            pk = st.pop()
            if op == OP_CHECKSIGPQADD:
                n, sig = _cast_num(st.pop()), st.pop()
            else:
                sig = st.pop()
            if not pk:
                raise ScriptError("empty PQ public key")
            alg = PQ_ALGS.get(pk[0])
            ok = False
            if alg is None:
                ok = bool(sig)            # unknown alg id: upgrade hook (success)
            elif sig:
                budget -= alg.cost
                if budget < 0:
                    raise ScriptError("validation weight budget exceeded")
                msg = tx.sighash(idx, leafhash + bytes([alg.alg_id]))
                try:
                    alg.module.verify(pk[1:], msg, sig, context=PQ_CONTEXT)
                    ok = True
                except Exception:
                    raise ScriptError(f"non-empty invalid {alg.name} signature")
            if op == OP_CHECKSIGPQVERIFY:
                if not ok:
                    raise ScriptError("CHECKSIGPQVERIFY failed")
            elif op == OP_CHECKSIGPQADD:
                st.append(bytes([n + (1 if ok else 0)]))
            else:
                st.append(b"\x01" if ok else b"")
            continue
        if op == OP_NUMEQUAL:
            a, b = _cast_num(st.pop()), _cast_num(st.pop())
            st.append(b"\x01" if a == b else b""); continue
        raise ScriptError(f"opcode 0x{op:02x} not modelled")
    if len(st) != 1 or not st[0]:
        raise ScriptError("cleanstack / false result")
    return True


def pq_sign(alg_id: int, sk: bytes, tx: Tx, idx: int, leafhash: bytes) -> bytes:
    alg = PQ_ALGS[alg_id]
    return alg.module.sign(sk, tx.sighash(idx, leafhash + bytes([alg_id])), context=PQ_CONTEXT)


def schnorr_sign_leaf(sk: PrivateKey, tx: Tx, idx: int, leafhash: bytes) -> bytes:
    return sk.sign_schnorr(tx.sighash(idx, leafhash + b"\x00"))


# ---------------------------------------------------------------------------
# BIP-32 (subset) -- used by Tier-S evidence
# ---------------------------------------------------------------------------
HARD = 0x80000000


def bip32_master(seed: bytes) -> Tuple[int, bytes]:
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(i[:32], "big"), i[32:]


def ckd_priv(k: int, c: bytes, i: int) -> Tuple[int, bytes]:
    if i >= HARD:
        data = b"\x00" + k.to_bytes(32, "big") + struct.pack(">I", i)
    else:
        data = PrivateKey.from_int(k).public_key.format(True) + struct.pack(">I", i)
    I = hmac.new(c, data, hashlib.sha512).digest()
    il = int.from_bytes(I[:32], "big")
    if il >= N_SECP:
        raise ValueError("invalid child (probability < 2^-127)")
    return (il + k) % N_SECP, I[32:]


def derive(k: int, c: bytes, path: List[int]) -> Tuple[int, bytes]:
    for i in path:
        k, c = ckd_priv(k, c, i)
    return k, c


# ---------------------------------------------------------------------------
# SA-CDR: commitments and evidence
# ---------------------------------------------------------------------------
def locator(tier: int, sigma: bytes) -> bytes:
    return tagged_hash("QUASAR/Locator", bytes([tier]) + sigma)


def commit_hash(tier: int, sigma: bytes, plan_root: bytes) -> bytes:
    return tagged_hash("QUASAR/Commit", bytes([tier]) + sigma + plan_root)


def commitment_output(tier: int, sigma: bytes, plan_root: bytes) -> TxOut:
    payload = TAG_COMMIT_RECORD + bytes([tier]) + locator(tier, sigma) + commit_hash(tier, sigma, plan_root)
    return TxOut(0, Spk("OP_RETURN", payload))


@dataclass
class Evidence:
    tier: int
    sigma: bytes
    plan_index: int
    plan_path: List[bytes]
    # Tier-S: per covered input, the derivation path below the revealed node
    paths: Dict[int, List[int]] = field(default_factory=dict)

    def encode(self) -> bytes:
        b = TAG_EVIDENCE + bytes([self.tier]) + ser_compact(len(self.sigma)) + self.sigma
        b += struct.pack("<I", self.plan_index) + ser_compact(len(self.plan_path)) + b"".join(self.plan_path)
        b += ser_compact(len(self.paths))
        for vin_idx, p in sorted(self.paths.items()):
            b += ser_compact(vin_idx) + ser_compact(len(p)) + b"".join(struct.pack("<I", x) for x in p)
        return b

    @staticmethod
    def decode(b: bytes) -> "Evidence":
        assert b.startswith(TAG_EVIDENCE)
        i = len(TAG_EVIDENCE)
        tier = b[i]; i += 1
        n = b[i]; i += 1
        sigma = b[i:i + n]; i += n
        plan_index = struct.unpack("<I", b[i:i + 4])[0]; i += 4
        d = b[i]; i += 1
        plan_path = [b[i + 32 * j:i + 32 * (j + 1)] for j in range(d)]; i += 32 * d
        m = b[i]; i += 1
        paths = {}
        for _ in range(m):
            vin_idx = b[i]; i += 1
            L = b[i]; i += 1
            paths[vin_idx] = [struct.unpack("<I", b[i + 4 * j:i + 4 * j + 4])[0] for j in range(L)]
            i += 4 * L
        return Evidence(tier, sigma, plan_index, plan_path, paths)


def plan_root(effects: List[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    leaves = [tagged_hash("QUASAR/PlanLeaf", e) for e in effects]
    return merkle_root_and_paths(leaves)


@dataclass
class Record:
    height: int
    tier: int
    loc: bytes
    com: bytes


# ---------------------------------------------------------------------------
# Quantum adversary model
# ---------------------------------------------------------------------------
class ShorOracle:
    """Idealised CRQC: returns the discrete log of any secp256k1 public key
    that was generated in the simulation (stands in for Shor's algorithm)."""

    def __init__(self):
        self._table: Dict[bytes, int] = {}

    def register(self, sk: PrivateKey):
        self._table[sk.public_key.format(True)] = sk.to_int()
        self._table[sk.public_key.format(False)] = sk.to_int()   # uncompressed (Satoshi-era)
        self._table[xonly(sk)] = sk.to_int()

    def register_int(self, k: int):
        self.register(PrivateKey.from_int(k))

    def break_key(self, pk: bytes) -> PrivateKey:
        return PrivateKey.from_int(self._table[pk])


# ---------------------------------------------------------------------------
# Q5 objects: attestations, openings, Tier-E evidence, notarisation
# ---------------------------------------------------------------------------
def pq_key_commit(alg_pk: bytes) -> bytes:
    return tagged_hash("QUASAR/PQKey", alg_pk)


def recovery_commit(r: bytes) -> bytes:
    return tagged_hash("QUASAR/RecoveryCode", r)


def attest_msg(mode: int, pk: bytes, rho: bytes) -> bytes:
    """Message signed once by the legacy key (encodable as a BIP-322 /
    legacy signmessage payload)."""
    return tagged_hash("QUASAR/Attest", bytes([mode]) + pk + rho)


@dataclass
class Attestation:
    mode: int
    pk: bytes            # 33-byte compressed (ECDSA) or 32-byte x-only (Schnorr)
    rho: bytes           # commitment to a PQ key or to a recovery code
    sig: bytes

    def encode(self) -> bytes:
        return tlv(bytes([self.mode]), self.pk, self.rho, self.sig)

    @staticmethod
    def decode(b: bytes) -> "Attestation":
        m, pk, rho, sig = untlv(b)
        return Attestation(m[0], pk, rho, sig)

    def commitment(self) -> bytes:
        return tagged_hash("QUASAR/AttestCommit", self.encode())

    def verify(self) -> bool:
        msg = attest_msg(self.mode, self.pk, self.rho)
        try:
            if len(self.pk) in (33, 65):          # compressed or uncompressed (Satoshi-era)
                return PublicKey(self.pk).verify(self.sig, msg, hasher=None)
            if len(self.pk) == 32:
                return PublicKeyXOnly(self.pk).verify(self.sig, msg)
            return False
        except Exception:
            return False


def make_attestation(sk: PrivateKey, mode: int, rho: bytes, xonly_key: bool = False) -> Attestation:
    pk = xonly(sk) if xonly_key else sk.public_key.format(True)
    msg = attest_msg(mode, pk, rho)
    sig = sk.sign_schnorr(msg) if xonly_key else sk.sign(msg, hasher=None)
    return Attestation(mode, pk, rho, sig)


def attest_registration_output(att: Attestation) -> TxOut:
    """Hidden registration: reveals neither the key nor the binding."""
    return TxOut(0, Spk("OP_RETURN", TAG_ATTEST_RECORD + locator(TIER_E, att.pk) + att.commitment()))


def attest_opening_output(att: Attestation, c_plan: bytes = b"\x00" * 32) -> TxOut:
    return TxOut(0, Spk("OP_RETURN", TAG_ATTEST_OPEN + tlv(att.encode(), c_plan)))


def attest_binds(pk: bytes, ent: "UtxoEntry") -> bool:
    kind, data = ent.out.spk.kind, ent.out.spk.data
    if kind == "P2PK":
        return pk == data
    if kind == "P2PKH":
        return len(pk) in (33, 65) and hash160(pk) == data
    if kind == "P2WPKH":
        return len(pk) == 33 and hash160(pk) == data       # BIP-143: compressed only
    if kind == "P2TR":
        return pk == data                      # the exposed output key itself
    return False


def anchor_leaf(att: "Attestation") -> bytes:
    return tagged_hash("QUASAR/AnchorLeaf", locator(TIER_E, att.pk) + att.commitment())


def attest_anchor_output(atts: List["Attestation"]):
    """v2: one 36-byte record timestamps any number of hidden registrations
    (OpenTimestamps-style aggregation); node state is O(1) per anchor."""
    root, paths = merkle_root_and_paths([anchor_leaf(a) for a in atts])
    return TxOut(0, Spk("OP_RETURN", TAG_ATTEST_ANCHOR + root)), root, paths


def attest_opening_output_anchored(att: "Attestation", root: bytes, path: List[bytes],
                                   c_plan: bytes = b"\x00" * 32) -> TxOut:
    return TxOut(0, Spk("OP_RETURN", TAG_ATTEST_OPEN + tlv(att.encode(), c_plan, root, b"".join(path))))


def tier_e_msg(tx: Tx) -> bytes:
    return tagged_hash("QUASAR/ESigMsg", tx.effect() + struct.pack("<I", tx.locktime))


@dataclass
class EvidenceE:
    pk: bytes
    mode: int
    pq_pk: bytes          # alg || pk  (MODE_PQ), empty for MODE_R
    secret: bytes         # PQ signature (MODE_PQ) or recovery code r (MODE_R)
    plan_path: List[bytes] = field(default_factory=list)

    def encode(self) -> bytes:
        return TAG_EVIDENCE_E + tlv(self.pk, bytes([self.mode]), self.pq_pk, self.secret,
                                    b"".join(self.plan_path))

    @staticmethod
    def decode(b: bytes) -> "EvidenceE":
        pk, m, pq_pk, secret, path = untlv(b[len(TAG_EVIDENCE_E):])
        return EvidenceE(pk, m[0], pq_pk, secret, [path[i:i + 32] for i in range(0, len(path), 32)])


@dataclass
class Opening:
    h_reg: int
    h_open: int
    att: Attestation
    c_plan: bytes


def notary_root_output(wtxids: List[bytes]):
    leaves = [tagged_hash("QUASAR/NotaryLeaf", w) for w in wtxids]
    root, paths = merkle_root_and_paths(leaves)
    return TxOut(0, Spk("OP_RETURN", TAG_NOTARY_ROOT + root)), root, paths


def notary_open_output(root: bytes, wtxid: bytes, path: List[bytes]) -> TxOut:
    return TxOut(0, Spk("OP_RETURN", TAG_NOTARY_OPEN + tlv(root, wtxid, b"".join(path))))


# ---------------------------------------------------------------------------
# Chain state and the two validity predicates
# ---------------------------------------------------------------------------
class ValidationError(Exception):
    pass


@dataclass
class UtxoEntry:
    out: TxOut
    height: int


class Chain:
    def __init__(self, params: Params, rules: str = "new", canary: Optional[Tuple[bytes, int]] = None):
        assert rules in ("old", "new")
        self.p, self.rules = params, rules
        self.height = 0
        self.utxo: Dict[Tuple[bytes, int], UtxoEntry] = {}
        self.registry: Dict[bytes, List[Record]] = {}
        self.canary = canary
        self.sunset = params.sunset_height
        self._hourglass_used = 0
        self.canary_spent_at: Optional[int] = None
        # Q5 state
        self.attest_records: Dict[bytes, List[Tuple[int, bytes]]] = {}   # Loc -> [(h, T)]
        self.openings: Dict[bytes, List["Opening"]] = {}                # Loc -> openings
        self.notary_roots: Dict[bytes, int] = {}                         # root -> height
        self.notarised: set = set()                                      # opened wtxids
        self.anchors: Dict[bytes, int] = {}                              # v2: anchor root -> height
        self.exposed: Dict[bytes, int] = {}       # v2.1: exposure id -> first on-chain height
        self.revealed_loc: Dict[bytes, int] = {}  # v2.1: locator -> height of first reveal

    def _expose(self, pk: bytes):
        for k in exposure_keys(pk):
            self.exposed.setdefault(k, self.height)

    def first_exposure(self, pk: bytes) -> Optional[int]:
        hs = [self.exposed[k] for k in exposure_keys(pk) if k in self.exposed]
        return min(hs) if hs else None

    # -- helpers ----------------------------------------------------------
    def fund(self, out: TxOut, tag: bytes) -> Tuple[bytes, int]:
        op = (sha256(b"coinbase" + tag + struct.pack("<I", self.height)), 0)
        self.utxo[op] = UtxoEntry(out, self.height)
        if out.spk.kind == "P2PK":
            self._expose(out.spk.data)
        return op

    def mine(self, n: int = 1):
        for _ in range(n):
            self.height += 1
            self._hourglass_used = 0

    def sunset_active(self) -> bool:
        return self.rules == "new" and self.height >= self.sunset

    def trigger_now(self):
        """Shield: miner tripwire / lockdown signal or any other trigger --
        default-deny for ECC authorisation from this block, no grace."""
        self.sunset = min(self.sunset, self.height)
        if self.canary_spent_at is None:
            self.canary_spent_at = self.height       # ECC no longer trusted for Q5 records

    def records(self, loc: bytes) -> List[Record]:
        return [r for r in self.registry.get(loc, []) if self.height - r.height < self.p.expiry]

    # -- old-node script validation (the pre-QUASAR predicate V_old) -------
    def _verify_legacy_auth(self, tx: Tx, idx: int, ent: UtxoEntry):
        a, kind, data = tx.vin[idx].auth, ent.out.spk.kind, ent.out.spk.data
        msg = tx.sighash(idx)
        if kind == "P2PK":
            if not PublicKey(data).verify(a["sig"], msg, hasher=None):
                raise ValidationError("bad ECDSA (P2PK)")
        elif kind in ("P2PKH", "P2WPKH"):
            if hash160(a["pk"]) != data:
                raise ValidationError("pubkey hash mismatch")
            if not PublicKey(a["pk"]).verify(a["sig"], msg, hasher=None):
                raise ValidationError("bad ECDSA")
        elif kind == "P2TR":
            if "control" not in a:                                  # key path
                if not PublicKeyXOnly(data).verify(a["sig"], msg):
                    raise ValidationError("bad Schnorr key-path signature")
            else:                                                   # script path
                ctrl, script = a["control"], a["script"]
                lv, p_x = ctrl[0] & 0xFE, ctrl[1:33]
                path = [ctrl[33 + 32 * j:65 + 32 * j] for j in range((len(ctrl) - 33) // 32)]
                root = compute_root(leaf_hash(lv, script), path)
                q, parity = taproot_tweak_pub(p_x, root)
                if q != data or parity != ctrl[0] & 1:
                    raise ValidationError("taproot commitment mismatch")
                if lv == LV_TAPSCRIPT:
                    if not eval_pq_tapscript(script, a["stack"], tx, idx, leaf_hash(lv, script),
                                             50 + sum(len(x) for x in a["stack"])):
                        raise ValidationError("tapscript failed")
                # unknown leaf version (incl. 0xC2): unconditionally valid (BIP-341)
        elif kind == "P2MR":
            pass                       # witness v2: unknown program, anyone-can-spend (BIP-141)
        else:
            raise ValidationError(f"unspendable {kind}")

    # -- QUASAR rules (the additional conjuncts of V_new) ------------------
    def _verify_p2mr(self, tx: Tx, idx: int, ent: UtxoEntry):
        a = tx.vin[idx].auth
        ctrl, script = a["control"], a["script"]
        lv = ctrl[0] & 0xFE
        if (len(ctrl) - 1) % 32:
            raise ValidationError("bad P2MR control block")
        if ctrl[0] & 1 != 1:
            raise ValidationError("P2MR control byte parity bit must be 1")
        path = [ctrl[1 + 32 * j:33 + 32 * j] for j in range((len(ctrl) - 1) // 32)]
        if not path:
            return          # BIP-360 v0.12.0: depth-zero tree -> succeed immediately
        lh = leaf_hash(lv, script)
        if compute_root(lh, path) != ent.out.spk.data:
            raise ValidationError("P2MR merkle root mismatch")
        self._exec_leaf(tx, idx, lv, script, a["stack"], lh, a)

    def _exec_leaf(self, tx, idx, lv, script, stack, lh, a):
        budget = 50 + sum(len(x) for x in stack) + len(script) + len(a["control"])
        if lv == LV_PQ:
            try:
                eval_pq_tapscript(script, stack, tx, idx, lh, budget)
            except ScriptError as e:
                raise ValidationError(f"PQ-tapscript: {e}")
        elif lv == LV_TAPSCRIPT:
            if self.sunset_active():
                raise ValidationError("ECC-authorised tapscript leaf after sunset")
            try:
                eval_pq_tapscript(script, stack, tx, idx, lh, budget)
            except ScriptError as e:
                raise ValidationError(f"tapscript: {e}")

    def _needs_sacdr(self, ent: UtxoEntry, a: dict) -> bool:
        kind = ent.out.spk.kind
        if kind in ("P2PKH", "P2WPKH"):
            return True
        if kind == "P2TR":
            if "control" not in a:
                return True                                   # key path
            return (a["control"][0] & 0xFE) == LV_TAPSCRIPT   # ECC leaf
        return False

    def _evidence_outputs(self, tx: Tx) -> List[Evidence]:
        return [Evidence.decode(o.spk.data) for o in tx.vout
                if o.spk.kind == "OP_RETURN" and o.spk.data.startswith(TAG_EVIDENCE)]

    def _binds(self, ev: Evidence, vin_idx: int, ent: UtxoEntry) -> bool:
        """Does evidence sigma open the commitment hidden in this output?"""
        kind, data = ent.out.spk.kind, ent.out.spk.data
        if ev.tier == TIER_0:                       # CLAIM policy: no secret at all
            return kind == "P2PK" and ev.sigma == data
        if ev.tier == TIER_P:
            if kind in ("P2PKH", "P2WPKH"):
                return hash160(ev.sigma) == data
            if kind == "P2TR":                      # sigma = P_x || merkle_root
                q, _ = taproot_tweak_pub(ev.sigma[:32], ev.sigma[32:64])
                return q == data
            return False
        if ev.tier in (TIER_S, TIER_SEED):
            if vin_idx not in ev.paths or len(ev.paths[vin_idx]) > MAX_DERIV_STEPS:
                return False
        if ev.tier == TIER_SEED:                    # v2: Electrum-style m/0/i paths have no
            if not 16 <= len(ev.sigma) <= 64:       # hardened step; the seed itself is the
                return False                        # hash-protected secret
            km, cm = bip32_master(ev.sigma)
            sk = PrivateKey.from_int(derive(km, cm, ev.paths[vin_idx])[0])
            if kind == "P2PK":
                return sk.public_key.format(True) == data
            if kind in ("P2PKH", "P2WPKH"):
                return hash160(sk.public_key.format(True)) == data
            if kind == "P2TR":
                return taproot_tweak_pub(xonly(sk), b"")[0] == data
            return False
        if ev.tier == TIER_S:                       # sigma = k_anc || c_anc
            # Hardened-boundary rule: the relative path must cross at least one
            # hardened step, so the revealed node is a hash commitment that no
            # (possibly leaked) descendant xpub + Shor can open.
            if not any(i >= HARD for i in ev.paths[vin_idx]):
                return False
            k, _ = derive(int.from_bytes(ev.sigma[:32], "big"), ev.sigma[32:64], ev.paths[vin_idx])
            sk = PrivateKey.from_int(k)
            if kind == "P2PK":
                return sk.public_key.format(True) == data
            if kind in ("P2PKH", "P2WPKH"):
                return hash160(sk.public_key.format(True)) == data
            if kind == "P2TR":                      # BIP-86 key-path-only output
                q, _ = taproot_tweak_pub(xonly(sk), b"")
                return q == data
        return False

    def _check_sacdr(self, tx: Tx, idx: int, ent: UtxoEntry):
        if self.height < self.p.q2_height:
            raise ValidationError("SA-CDR not active")
        evs = [e for e in self._evidence_outputs(tx) if self._binds(e, idx, ent)]
        if not evs:
            raise ValidationError("ECC spend after sunset without SA-CDR evidence")
        ev = evs[0]
        if len(ev.plan_path) > MAX_MERKLE_DEPTH:
            raise ValidationError("plan path too long")
        loc = locator(ev.tier, ev.sigma)
        if loc in self.revealed_loc:
            # v2.1 reveal-burn rule: once sigma is public, only records that PRECEDE its
            # first reveal count, and they no longer expire (the binding is permanent);
            # a record posted after the reveal -- by anyone -- is void.
            h_rev = self.revealed_loc[loc]
            recs = sorted((r for r in self.registry.get(loc, []) if r.height < h_rev),
                          key=lambda r: r.height)
        else:
            recs = sorted(self.records(loc), key=lambda r: r.height)
        if not recs:
            raise ValidationError("no live commitment for locator")
        first = recs[0]                                       # earliest-wins
        leaf = tagged_hash("QUASAR/PlanLeaf", tx.effect())
        root = compute_root(leaf, ev.plan_path)
        if first.com != commit_hash(ev.tier, ev.sigma, root):
            raise ValidationError("reveal does not match earliest commitment")
        delta = {TIER_S: self.p.delta_s, TIER_SEED: self.p.delta_s,
                 TIER_P: self.p.delta_h if self.p.tierp_hidden else self.p.delta_p,
                 TIER_0: self.p.delta_claim}[ev.tier]
        # Shield fix: maturity counts from max(record height, trigger height), so
        # records squatted long before the trigger give no head start.
        if self.height - max(first.height, self.sunset) < delta:
            raise ValidationError("commitment not mature")
        if self.p.shield_strict and ev.tier in (TIER_P, TIER_0) and not (
                ev.tier == TIER_P and self.p.tierp_hidden):
            raise ValidationError("Shield-Strict: leakable evidence (Tier-P/Tier-0) disabled")
        if self.p.tierp_hidden and ev.tier == TIER_P:
            e = self.first_exposure(ev.sigma)
            if e is not None and e <= first.height:
                raise ValidationError("Shield-Hidden: commitment does not predate key exposure")
            t0 = max(first.height, self.sunset)
            if any(r.com != first.com and r.height < t0 + delta for r in recs[1:]):
                raise ValidationError("Shield-Hidden: contested before maturity -> frozen")
        # Shield fix: an opened pre-quantum (Tier-E) attestation for the same key
        # dominates weaker Tier-P / Tier-0 claims on outputs bound to that key.
        if ev.tier in (TIER_P, TIER_0):
            key = ent.out.spk.data if ent.out.spk.kind in ("P2PK", "P2TR") else ev.sigma
            if self.openings.get(locator(TIER_E, key)):
                raise ValidationError("superseded by an opened pre-quantum attestation")

    def _check_p2pk_policy(self, ent: UtxoEntry, tx: Tx, idx: int):
        if not self.sunset_active():
            return
        if self._q5_authorises(tx, idx, ent):                 # Q5: notarised / Tier-E
            return
        if any(e.tier == TIER_S and self._binds(e, idx, ent) for e in self._evidence_outputs(tx)):
            self._check_sacdr(tx, idx, ent)                   # HD-derived P2PK: rescuable
            return
        pol = self.p.p2pk_policy
        if pol == "CLAIM":                                    # public claim, long delay
            self._check_sacdr(tx, idx, ent)
            return
        if pol == "FREEZE":
            raise ValidationError("P2PK frozen after sunset")
        if pol == "HOURGLASS":
            if self._hourglass_used + ent.out.value > self.p.hourglass_sats_per_block:
                raise ValidationError("hourglass per-block limit exceeded")
            self._hourglass_used += ent.out.value

    # -- Q5: legacy & immutable wallets ------------------------------------
    def cutoff(self) -> int:
        c = self.p.cutoff_height if self.p.cutoff_height is not None else self.p.sunset_height
        if self.canary_spent_at is not None:
            c = min(c, self.canary_spent_at)            # no grace: ECC untrusted from here
        return c

    def _record_q5(self, data: bytes):
        h = self.height
        if data.startswith(TAG_ATTEST_RECORD) and len(data) == 68:
            self.attest_records.setdefault(data[4:36], []).append((h, data[36:68]))
        elif data.startswith(TAG_NOTARY_ROOT) and len(data) == 36:
            self.notary_roots.setdefault(data[4:36], h)
        elif data.startswith(TAG_ATTEST_ANCHOR) and len(data) == 36:
            self.anchors.setdefault(data[4:36], h)
        elif data.startswith(TAG_NOTARY_OPEN):
            root, wtxid, path = untlv(data[4:])
            if len(path) > 32 * MAX_MERKLE_DEPTH:
                return
            h_root = self.notary_roots.get(root)
            if h_root is None or h_root >= self.cutoff():
                return                                   # not notarised before cutoff
            leaf = tagged_hash("QUASAR/NotaryLeaf", wtxid)
            if compute_root(leaf, [path[i:i + 32] for i in range(0, len(path), 32)]) == root:
                self.notarised.add(wtxid)
        elif data.startswith(TAG_ATTEST_OPEN):
            fields = untlv(data[4:])
            a_bytes, c_plan = fields[0], fields[1]
            att = Attestation.decode(a_bytes)
            self._expose(att.pk)                         # an opening reveals the key
            if not att.verify():
                return                                   # invalid ECC attestation: ignored
            loc = locator(TIER_E, att.pk)
            regs = [hr for hr, t in self.attest_records.get(loc, [])
                    if t == att.commitment() and hr < self.cutoff()]
            if len(fields) == 4 and len(fields[3]) <= 32 * MAX_MERKLE_DEPTH:   # v2: anchored
                root, path = fields[2], fields[3]
                h_anchor = self.anchors.get(root)
                if (h_anchor is not None and h_anchor < self.cutoff() and
                        compute_root(anchor_leaf(att), [path[i:i + 32] for i in range(0, len(path), 32)]) == root):
                    regs.append(h_anchor)
            if not regs:
                return                                   # no pre-cutoff registration
            self.openings.setdefault(loc, []).append(Opening(min(regs), h, att, c_plan))

    def _q5_authorises(self, tx: Tx, idx: int, ent: UtxoEntry) -> bool:
        """True if Q5 authorises this ECC input after the sunset; raises if a
        Tier-E evidence blob is present but invalid; False if Q5 does not apply."""
        if tx.wtxid() in self.notarised:
            return True                                  # notarised pre-signed transaction
        for o in tx.vout:
            if o.spk.kind == "OP_RETURN" and o.spk.data.startswith(TAG_EVIDENCE_E):
                ev = EvidenceE.decode(o.spk.data)
                if attest_binds(ev.pk, ent):
                    self._check_tier_e(tx, ev)
                    return True
        return False

    def _check_tier_e(self, tx: Tx, ev: "EvidenceE"):
        loc = locator(TIER_E, ev.pk)
        ops = self.openings.get(loc, [])
        if not ops:
            raise ValidationError("Tier-E: no opened pre-cutoff attestation")
        win = min(ops, key=lambda o: (o.h_reg, o.h_open))    # earliest registration wins
        if self.height - win.h_open < self.p.delta_e:
            raise ValidationError("Tier-E: winning opening not mature")
        if ev.mode != win.att.mode:
            raise ValidationError("Tier-E: mode mismatch")
        if ev.mode == MODE_PQ:
            alg = PQ_ALGS.get(ev.pq_pk[0])
            if alg is None or pq_key_commit(ev.pq_pk) != win.att.rho:
                raise ValidationError("Tier-E: PQ key not the attested one")
            try:
                alg.module.verify(ev.pq_pk[1:], tier_e_msg(tx), ev.secret, context=PQ_CONTEXT)
            except Exception:
                raise ValidationError("Tier-E: invalid PQ signature")
        else:
            if len(ev.plan_path) > MAX_MERKLE_DEPTH:
                raise ValidationError("plan path too long")
            if recovery_commit(ev.secret) != win.att.rho:
                raise ValidationError("Tier-E: wrong recovery code")
            leaf = tagged_hash("QUASAR/PlanLeaf", tx.effect())
            root = compute_root(leaf, ev.plan_path)
            if tagged_hash("QUASAR/CommitR", ev.secret + root) != win.c_plan:
                raise ValidationError("Tier-E: plan does not match the winning opening")

    # -- transaction validation -------------------------------------------
    def validate(self, tx: Tx):
        if tx.locktime > self.height:                          # old consensus rule
            raise ValidationError("locktime not reached")
        if (self.p.shield_strict and self.sunset_active() and tx.wtxid() not in self.notarised
                and any(o.spk.kind in ("P2PK", "P2PKH", "P2WPKH", "P2TR") for o in tx.vout)):
            raise ValidationError("Shield-Strict: creating ECC-locked outputs after the trigger")
        spent_value = 0
        for idx, txin in enumerate(tx.vin):
            ent = self.utxo.get(txin.prevout)
            if ent is None:
                raise ValidationError("missing or spent input")
            spent_value += ent.out.value
            kind = ent.out.spk.kind
            # V_old: always required (additive authentication principle)
            self._verify_legacy_auth(tx, idx, ent)
            if self.rules == "old":
                continue
            # V_new: additional conjuncts
            if kind == "P2MR" and self.height >= self.p.q1_height:
                self._verify_p2mr(tx, idx, ent)
            elif kind == "P2TR" and "control" in txin.auth and self.height >= self.p.q1_height:
                lv = txin.auth["control"][0] & 0xFE
                lh = leaf_hash(lv, txin.auth["script"])
                self._exec_leaf(tx, idx, lv, txin.auth["script"], txin.auth["stack"], lh, txin.auth)
            if kind == "P2PK":
                self._check_p2pk_policy(ent, tx, idx)
            elif self.sunset_active() and self._needs_sacdr(ent, txin.auth):
                if not self._q5_authorises(tx, idx, ent):
                    self._check_sacdr(tx, idx, ent)
        if sum(o.value for o in tx.vout) > spent_value:
            raise ValidationError("outputs exceed inputs")

    def apply(self, tx: Tx):
        self.validate(tx)
        txid = tx.txid()
        for txin in tx.vin:                                    # v2.1: exposure index
            ent, a = self.utxo[txin.prevout], txin.auth
            if ent.out.spk.kind in ("P2PKH", "P2WPKH") and "pk" in a:
                self._expose(a["pk"])
            elif ent.out.spk.kind == "P2TR" and "control" in a:
                self._expose(a["control"][1:33])
        for txin in tx.vin:
            del self.utxo[txin.prevout]
            if self.rules == "new" and self.canary and txin.prevout == self.canary:
                self.sunset = min(self.sunset, self.height + self.p.canary_grace)
                self.canary_spent_at = self.height
        for n, o in enumerate(tx.vout):
            if o.spk.kind == "P2PK":
                self._expose(o.spk.data)
            if o.spk.kind == "OP_RETURN" and o.spk.data.startswith(TAG_EVIDENCE):
                try:
                    ev = Evidence.decode(o.spk.data)
                    if ev.tier in (TIER_P, TIER_0):
                        self._expose(ev.sigma)
                    if self.rules == "new":
                        self.revealed_loc.setdefault(locator(ev.tier, ev.sigma), self.height)
                except Exception:
                    pass
            if o.spk.kind == "OP_RETURN":
                if (self.rules == "new" and self.height >= self.p.q2_height
                        and o.spk.data.startswith(TAG_COMMIT_RECORD) and len(o.spk.data) == 69):
                    tier, loc, com = o.spk.data[4], o.spk.data[5:37], o.spk.data[37:69]
                    self.registry.setdefault(loc, []).append(Record(self.height, tier, loc, com))
                if self.rules == "new" and self.height >= self.p.registration_epoch:
                    self._record_q5(o.spk.data)      # v2: retroactive (indexed from epoch)
                continue
            self.utxo[(txid, n)] = UtxoEntry(o, self.height)
        return txid


# ---------------------------------------------------------------------------
# Wallet-side helpers
# ---------------------------------------------------------------------------
def sign_legacy(tx: Tx, idx: int, sk: PrivateKey, kind: str):
    msg = tx.sighash(idx)
    if kind == "P2PK":
        tx.vin[idx].auth = {"sig": sk.sign(msg, hasher=None)}
    elif kind in ("P2PKH", "P2WPKH"):
        tx.vin[idx].auth = {"sig": sk.sign(msg, hasher=None), "pk": sk.public_key.format(True)}
    elif kind == "P2TR":
        tx.vin[idx].auth = {"sig": sk.sign_schnorr(msg)}
    else:
        raise ValueError(kind)


def quantum_ready_taproot(internal: PrivateKey, alg_id: int, pq_pk: bytes):
    """Q0: BIP-86-style key with a hidden PQ leaf (leaf version 0xC2)."""
    script = pq_leaf_script(alg_id, pq_pk)
    lh = leaf_hash(LV_PQ, script)
    root = lh                                   # single-leaf tree
    q, parity = taproot_tweak_pub(xonly(internal), root)
    control = bytes([LV_PQ | parity]) + xonly(internal)
    return Spk("P2TR", q), script, control, root


def p2mr_output(leaves: List[Tuple[int, bytes]]):
    """Q1: P2MR output committing to a list of (leaf_version, script).
    Use >= 2 leaves: BIP-360 v0.12.0 makes depth-zero trees anyone-can-spend.
    QUASAR recommends a lattice primary leaf plus a hash-based backup leaf."""
    hashes = [leaf_hash(v, s) for v, s in leaves]
    root, paths = merkle_root_and_paths(hashes)
    controls = [bytes([v | 1]) + b"".join(paths[i]) for i, (v, _) in enumerate(leaves)]
    return Spk("P2MR", root), controls
