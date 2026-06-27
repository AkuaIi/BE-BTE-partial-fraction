"""BLS12-381 bilinear group wrapper for batch encryption."""

from __future__ import annotations

import base64
import json
from typing import Any

from py_ecc.optimized_bls12_381 import (
    FQ12,
    G1,
    G2,
    add as g1_add,
    curve_order,
    multiply,
    neg,
    pairing,
)

from core.field_math import P, mod_inv, random_scalar


def e(g1_pt: tuple, g2_pt: tuple) -> FQ12:
    """Bilinear pairing e: G1 x G2 -> GT."""
    return pairing(g2_pt, g1_pt)


def g1(scalar: int) -> tuple:
    return multiply(G1, scalar % P)


def g2(scalar: int) -> tuple:
    return multiply(G2, scalar % P)


def g1_one() -> tuple:
    return G1


def g2_one() -> tuple:
    return G2


def g1_lincomb(terms: list[tuple[int, tuple]]) -> tuple:
    """Sum of scalar * point in G1."""
    acc = None
    for coeff, pt in terms:
        term = multiply(pt, coeff % P)
        acc = term if acc is None else g1_add(acc, term)
    if acc is None:
        raise ValueError("empty linear combination")
    return acc


def g1_add_pts(a: tuple, b: tuple) -> tuple:
    return g1_add(a, b)


def g1_sub(a: tuple, b: tuple) -> tuple:
    return g1_add(a, neg(b))


def g1_scale(pt: tuple, scalar: int) -> tuple:
    return multiply(pt, scalar % P)


def gt_one() -> FQ12:
    return FQ12([1] + [0] * 11)


def gt_add(a: FQ12, b: FQ12) -> FQ12:
    """Group operation in GT (multiplicative)."""
    return a * b


def gt_sub(a: FQ12, b: FQ12) -> FQ12:
    """Divide a by b in GT."""
    return a * b.inv()


def gt_scale(gt: FQ12, scalar: int) -> FQ12:
    """Exponentiate GT element by scalar."""
    return gt ** (scalar % P)


def gt_zero() -> FQ12:
    return gt_one()


def fq12_coeffs(val: FQ12) -> list[int]:
    return [int(c) for c in val.coeffs]


def fq12_from_coeffs(coeffs: list[int]) -> FQ12:
    return FQ12([int(c) for c in coeffs])


def serialize_g1(pt: tuple) -> str:
    x, y, z = pt
    data = {"x": int(x.n), "y": int(y.n), "z": int(z.n)}
    return base64.b64encode(json.dumps(data).encode()).decode()


def deserialize_g1(s: str) -> tuple:
    data = json.loads(base64.b64decode(s.encode()))
    from py_ecc.optimized_bls12_381 import FQ

    x = FQ(data["x"])
    y = FQ(data["y"])
    z = FQ(data["z"])
    return (x, y, z)


def serialize_g2(pt: tuple) -> str:
    x, y, z = pt

    def _fq2_coeffs(fq2) -> list[int]:
        return [int(c) for c in fq2.coeffs]

    data = {"x": _fq2_coeffs(x), "y": _fq2_coeffs(y), "z": _fq2_coeffs(z)}
    return base64.b64encode(json.dumps(data).encode()).decode()


def deserialize_g2(s: str) -> tuple:
    data = json.loads(base64.b64decode(s.encode()))
    from py_ecc.optimized_bls12_381 import FQ2

    x = FQ2([int(c) for c in data["x"]])
    y = FQ2([int(c) for c in data["y"]])
    z = FQ2([int(c) for c in data["z"]])
    return (x, y, z)


def serialize_gt(val: FQ12) -> str:
    return base64.b64encode(json.dumps(fq12_coeffs(val)).encode()).decode()


def deserialize_gt(s: str) -> FQ12:
    return fq12_from_coeffs(json.loads(base64.b64decode(s.encode())))


def to_jsonable(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, FQ12):
        return {"__gt__": fq12_coeffs(obj)}
    if isinstance(obj, tuple) and len(obj) == 3:
        # heuristic: G1/G2 point stored raw — should not happen
        return str(obj)
    return obj
 