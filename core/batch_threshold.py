"""Batch Threshold Encryption — Constructions 2 & 3."""

from __future__ import annotations

from dataclasses import dataclass, field

from py_ecc.optimized_bls12_381 import add as ec_add, multiply

from core.batch_encryption import BECiphertext, BEKeys, decrypt, encrypt, setup
from core.field_math import P, eval_pi, lagrange_coefficients, shamir_share
from core.nizk import verify
from core.pairing_group import (
    deserialize_g1,
    deserialize_g2,
    e,
    g1_lincomb,
    g1_scale,
    g2,
    g2_one,
    gt_add,
    serialize_g1,
    serialize_g2,
)


@dataclass
class BTEPartyKey:
    party_id: int
    ell: int
    shares: list[int]

    def to_dict(self) -> dict:
        return {"party_id": self.party_id, "ell": self.ell, "shares": self.shares}

    @classmethod
    def from_dict(cls, d: dict) -> "BTEPartyKey":
        return cls(party_id=d["party_id"], ell=d["ell"], shares=[int(s) for s in d["shares"]])


@dataclass
class BTEPublic:
    ell: int
    n: int
    t: int
    ek: BEKeys
    vk: list[list[str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"ell": self.ell, "n": self.n, "t": self.t, "ek": self.ek.to_dict(), "vk": self.vk}


@dataclass
class BTESecretBundle:
    parties: list[BTEPartyKey]
    ek: BEKeys


def threshold_setup(ell: int, n: int, t: int) -> tuple[BTEPublic, BTESecretBundle]:
    ek_pub, ek_sec = setup(ell)
    x = ek_sec.x
    # One Shamir polynomial per index i — must not re-sample per party
    index_shares: list[dict[int, int]] = []
    for i in range(1, ell + 1):
        index_shares.append(shamir_share(eval_pi(x, i), t, n))

    parties: list[BTEPartyKey] = []
    vk: list[list[str]] = []

    for party in range(1, n + 1):
        shares_i = [index_shares[i - 1][party] for i in range(1, ell + 1)]
        vk_i = [serialize_g2(g2(s)) for s in shares_i]
        parties.append(BTEPartyKey(party_id=party, ell=ell, shares=shares_i))
        vk.append(vk_i)

    return BTEPublic(ell=ell, n=n, t=t, ek=ek_pub, vk=vk), BTESecretBundle(parties=parties, ek=ek_sec)


def pre_dec_share(ek_sum: str, party: BTEPartyKey, ciphertexts: list[BECiphertext]) -> str | None:
    for ct in ciphertexts:
        if not verify(ek_sum, ct.c1, ct.c2, ct.proof):
            return None
    terms = [(party.shares[idx], deserialize_g1(ct.c1)) for idx, ct in enumerate(ciphertexts)]
    return serialize_g1(g1_lincomb(terms))
  

def combine_shares(t: int, party_ids: list[int], shares: list[str]) -> str:
    if len(party_ids) < t:
        raise ValueError("insufficient parties")
    ids = party_ids[:t]
    pts = [deserialize_g1(s) for s in shares[:t]]
    acc = None
    for pid, pt in zip(ids, pts):
        lam = lagrange_coefficients(ids, pid)
        term = g1_scale(pt, lam)
        acc = term if acc is None else ec_add(acc, term)
    return serialize_g1(acc)


def combine_robust(
    t: int,
    party_ids: list[int],
    shares: list[str],
    vk: list[list[str]],
    ciphertexts: list[BECiphertext],
) -> tuple[str | None, list[int]]:
    blamed: list[int] = []
    valid_ids: list[int] = []
    valid_shares: list[str] = []
    g2_1 = g2_one()

    for pid, sbk_j, vk_j in zip(party_ids, shares, vk):
        lhs = None
        for i, ct in enumerate(ciphertexts):
            term = e(deserialize_g1(ct.c1), deserialize_g2(vk_j[i]))
            lhs = term if lhs is None else gt_add(lhs, term)
        rhs = e(deserialize_g1(sbk_j), g2_1)
        if lhs != rhs:
            blamed.append(pid)
        else:
            valid_ids.append(pid)
            valid_shares.append(sbk_j)

    if len(valid_ids) < t:
        return None, blamed
    return combine_shares(t, valid_ids, valid_shares), blamed


def threshold_decrypt(public: BTEPublic, sbk: str, ciphertexts: list[BECiphertext]):
    return decrypt(public.ek, sbk, ciphertexts)


bte_encrypt = encrypt
