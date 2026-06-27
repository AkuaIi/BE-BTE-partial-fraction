"""Finite field arithmetic and partial fraction helpers (Boneh et al. Construction 1)."""

from __future__ import annotations

import secrets
from typing import Iterable

from py_ecc.optimized_bls12_381 import curve_order

P = curve_order


def mod_inv(a: int, p: int = P) -> int:
    a %= p
    if a == 0:
        raise ZeroDivisionError("division by zero")
    return pow(a, -1, p)


def mod_sub(a: int, b: int, p: int = P) -> int:
    return (a - b) % p


def mod_add(a: int, b: int, p: int = P) -> int:
    return (a + b) % p


def random_scalar(p: int = P) -> int:
    return secrets.randbelow(p - 1) + 1


def eval_pi(x: int, i: int, p: int = P) -> int:
    """p_i(x) = 1 / (x + i) in F_p."""
    return mod_inv(mod_add(x, i, p), p)


def inv_diff(j: int, i: int, p: int = P) -> int:
    """1 / (j - i) in F_p."""
    return mod_inv(mod_sub(j, i, p), p)


def lagrange_coefficients(indices: Iterable[int], j: int, p: int = P) -> int:
    """Lagrange coefficient lambda_j for reconstructing f(0) from shares at `indices`."""
    num = 1
    den = 1
    for m in indices:
        if m == j:
            continue
        num = (num * (-m)) % p
        den = (den * (j - m)) % p
    return (num * mod_inv(den, p)) % p


def shamir_share(secret: int, t: int, n: int, p: int = P) -> dict[int, int]:
    """t-of-n Shamir secret sharing; party ids are 1..n."""
    coeffs = [secret % p] + [secrets.randbelow(p) for _ in range(t - 1)]
    shares: dict[int, int] = {}
    for party in range(1, n + 1):
        val = 0
        power = 1
        for c in coeffs:
            val = (val + c * power) % p
            power = (power * party) % p
        shares[party] = val
    return shares


def shamir_reconstruct(shares: dict[int, int], p: int = P) -> int:
    indices = list(shares.keys())
    secret = 0
    for j in indices:
        lam = lagrange_coefficients(indices, j, p)
        secret = (secret + lam * shares[j]) % p
    return secret
 