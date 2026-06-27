"""Batch Encryption — Construction 1 (Boneh, Nema, Roy, Tas)."""

from __future__ import annotations

from dataclasses import dataclass, field

from py_ecc.optimized_bls12_381 import FQ12, G1, add as ec_add, multiply

from core.field_math import P, eval_pi, inv_diff, random_scalar
from core.nizk import NIZKProof, prove, verify
from core.pairing_group import (
    deserialize_g1,
    deserialize_g2,
    deserialize_gt,
    e,
    g1,
    g1_add_pts,
    g1_lincomb,
    g1_scale,
    g1_sub,
    g2,
    g2_one,
    gt_add,
    gt_scale,
    gt_sub,
    serialize_g1,
    serialize_g2,
    serialize_gt,
)


@dataclass
class BEKeys:
    ell: int
    x: int
    ek_sum: str
    ek_p0: str
    dk: list[str]

    def to_dict(self) -> dict:
        return {
            "ell": self.ell,
            "x": self.x,
            "ek_sum": self.ek_sum,
            "ek_p0": self.ek_p0,
            "dk": self.dk,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "BEKeys":
        return cls(ell=d["ell"], x=int(d["x"]), ek_sum=d["ek_sum"], ek_p0=d["ek_p0"], dk=d["dk"])


@dataclass
class BECiphertext:
    c1: str
    c2: str
    c3: str
    proof: NIZKProof
    r: int | None = field(default=None, repr=False)

    def to_dict(self) -> dict:
        return {"c1": self.c1, "c2": self.c2, "c3": self.c3, "proof": self.proof.to_dict()}

    @classmethod
    def from_dict(cls, d: dict) -> "BECiphertext":
        return cls(c1=d["c1"], c2=d["c2"], c3=d["c3"], proof=NIZKProof.from_dict(d["proof"]))


def _g2_add(a: tuple, b: tuple) -> tuple:
    return ec_add(a, b)


def _g2_scale(pt: tuple, coeff: int) -> tuple:
    return multiply(pt, coeff % P)


def setup(ell: int) -> tuple[BEKeys, BEKeys]:
    x = random_scalar()
    ek_sum_pt = g1_lincomb([(eval_pi(x, i), G1) for i in range(-1, ell + 1)])
    ek_p0_pt = g1_scale(G1, eval_pi(x, 0))
    dk_ser = [serialize_g2(g2(eval_pi(x, j))) for j in range(1, ell + 1)]

    public = BEKeys(ell=ell, x=0, ek_sum=serialize_g1(ek_sum_pt), ek_p0=serialize_g1(ek_p0_pt), dk=dk_ser)
    secret = BEKeys(ell=ell, x=x, ek_sum=public.ek_sum, ek_p0=public.ek_p0, dk=public.dk)
    return public, secret


def encrypt(ek: BEKeys, message: FQ12) -> BECiphertext:
    r = random_scalar()   
    ek_sum = deserialize_g1(ek.ek_sum)
    ek_p0 = deserialize_g1(ek.ek_p0)
    c1 = g1(r)
    c2 = g1_scale(ek_sum, r)
    c3 = gt_add(gt_scale(e(ek_p0, g2_one()), r), message)
    proof = prove(ek.ek_sum, serialize_g1(c1), serialize_g1(c2), r)
    return BECiphertext(c1=serialize_g1(c1), c2=serialize_g1(c2), c3=serialize_gt(c3), proof=proof, r=r)


def pre_dec(sk: BEKeys, ciphertexts: list[BECiphertext]) -> str | None:
    if len(ciphertexts) != sk.ell:
        return None
    for ct in ciphertexts:
        if not verify(sk.ek_sum, ct.c1, ct.c2, ct.proof):
            return None
    terms = [(eval_pi(sk.x, i), deserialize_g1(ct.c1)) for i, ct in enumerate(ciphertexts, start=1)]
    return serialize_g1(g1_lincomb(terms))


def decrypt(dk: BEKeys, sbk: str, ciphertexts: list[BECiphertext]) -> list[FQ12] | None:
    ell = dk.ell
    if len(ciphertexts) != ell:
        return None

    sbk_pt = deserialize_g1(sbk)
    tm = [e(deserialize_g1(ct.c1), deserialize_g2(dk.dk[i])) for i, ct in enumerate(ciphertexts)]

    dk_all = None
    for i in range(ell):
        dki = deserialize_g2(dk.dk[i])
        dk_all = dki if dk_all is None else _g2_add(dk_all, dki)

    messages: list[FQ12] = []
    for j in range(1, ell + 1):
        ctj = ciphertexts[j - 1]
        ctj1 = deserialize_g1(ctj.c1)
        ctj2 = deserialize_g1(ctj.c2)
        ctj3 = deserialize_gt(ctj.c3)
        dkj = deserialize_g2(dk.dk[j - 1])

        coeff_j = sum(inv_diff(j, i) for i in range(-1, ell + 1) if i != j) % P
        inner = g1_add_pts(g1_sub(ctj2, sbk_pt), g1_scale(ctj1, coeff_j))
        for i in range(1, ell + 1):
            if i != j:
                inner = g1_sub(inner, g1_scale(deserialize_g1(ciphertexts[i - 1].c1), inv_diff(j, i)))

        dk_sum_other = None
        tm_sum = None
        for i in range(1, ell + 1):
            if i == j:
                continue
            coeff = inv_diff(j, i)
            term = _g2_scale(deserialize_g2(dk.dk[i - 1]), coeff)
            dk_sum_other = term if dk_sum_other is None else _g2_add(dk_sum_other, term)
            tcontrib = gt_scale(tm[i - 1], coeff)
            tm_sum = tcontrib if tm_sum is None else gt_add(tm_sum, tcontrib)

        lj1 = e(inner, dkj)
        if dk_sum_other is not None:
            lj1 = gt_sub(lj1, e(ctj1, dk_sum_other))
        if tm_sum is not None:
            lj1 = gt_add(lj1, tm_sum)

        lj2 = gt_sub(e(ctj2, g2_one()), e(ctj1, dk_all))
        # R = j * ((j+1)*Lj,1 - Lj,2) = rj * [p0(x)]_T
        r_pad = gt_scale(gt_sub(gt_scale(lj1, (j + 1) % P), lj2), j % P)
        messages.append(gt_sub(ctj3, r_pad))

    return messages
