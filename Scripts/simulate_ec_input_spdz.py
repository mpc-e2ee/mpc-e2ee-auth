#!/usr/bin/env python3
"""
Single-party verifier for the core math in signal-ecdsa-party.cpp.

Inputs:
- sk   : scalar private key
- keyp : scalar MAC key share (single-party case)

It validates these intermediate products (single-party semantics):
1) pk = G * sk
2) shared_secret = remote_pk * sk
3) Input masking:
   rr_point = G * rr
   t_point = shared_secret - rr_point
   final_share = rr_point + t_point == shared_secret
4) MAC linearity:
   mac_rr = keyp * rr_point
   mac_t = keyp * t_point
   mac_total = mac_rr + mac_t == keyp * shared_secret
"""

from __future__ import annotations

import argparse
import random
from typing import Optional, Tuple


# secp256r1 / P-256 params
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

Point = Optional[Tuple[int, int]]
INF: Point = None


def parse_scalar(s: str) -> int:
    s = s.strip().lower()
    base = 16 if s.startswith("0x") else 16
    val = int(s, base)
    if val <= 0 or val >= N:
        raise ValueError("scalar must be in [1, n-1]")
    return val


def inv_mod(x: int, m: int) -> int:
    return pow(x, m - 2, m)


def is_on_curve(pt: Point) -> bool:
    if pt is INF:
        return True
    x, y = pt
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_neg(pt: Point) -> Point:
    if pt is INF:
        return INF
    x, y = pt
    return (x, (-y) % P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is INF:
        return p2
    if p2 is INF:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and (y1 + y2) % P == 0:
        return INF

    if x1 == x2 and y1 == y2:
        lam = (3 * x1 * x1 + A) * inv_mod((2 * y1) % P, P) % P
    else:
        lam = (y2 - y1) * inv_mod((x2 - x1) % P, P) % P

    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mul(k: int, pt: Point) -> Point:
    if k % N == 0 or pt is INF:
        return INF
    res = INF
    add = pt
    kk = k
    while kk > 0:
        if kk & 1:
            res = point_add(res, add)
        add = point_add(add, add)
        kk >>= 1
    return res


def sqrt_mod_p(v: int) -> int:
    # P-256 prime satisfies p % 4 == 3
    y = pow(v, (P + 1) // 4, P)
    if (y * y) % P != v % P:
        raise ValueError("no square root for compressed point")
    return y


def decompress_point(hex_str: str) -> Point:
    s = hex_str.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if len(s) != 66:
        raise ValueError("compressed P-256 public key must be 33 bytes (66 hex chars)")

    prefix = int(s[:2], 16)
    if prefix not in (2, 3):
        raise ValueError("compressed point prefix must be 02 or 03")

    x = int(s[2:], 16)
    rhs = (pow(x, 3, P) + A * x + B) % P
    y = sqrt_mod_p(rhs)
    want_odd = prefix & 1
    if (y & 1) != want_odd:
        y = (-y) % P

    pt = (x, y)
    if not is_on_curve(pt):
        raise ValueError("decompressed point is not on P-256")
    return pt


def compress_point(pt: Point) -> str:
    if pt is INF:
        raise ValueError("cannot compress point at infinity")
    x, y = pt
    prefix = "03" if (y & 1) else "02"
    return prefix + f"{x:064x}"


def must_eq(name: str, left, right) -> None:
    ok = left == right
    print(f"[{'OK' if ok else 'FAIL'}] {name}")
    if not ok:
        raise AssertionError(f"{name} failed")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Single-party EC+MAC verifier")
    parser.add_argument("--sk", required=True, help="private scalar (hex)")
    parser.add_argument("--keyp", required=True, help="MAC scalar key share (hex)")
    parser.add_argument(
        "--remote-pk",
        default="028A65676B8214D8C7B90E370A44668C7F62BD3314AD8CAF61E126231618761E78",
        help="remote compressed P-256 public key (hex)",
    )
    parser.add_argument(
        "--rr",
        default=None,
        help="optional mask scalar rr (hex); random if omitted",
    )
    parser.add_argument("--seed", type=int, default=20260407, help="RNG seed for rr")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    sk = parse_scalar(args.sk)
    keyp = parse_scalar(args.keyp)

    if args.rr is None:
        rr = random.Random(args.seed).randrange(1, N)
    else:
        rr = parse_scalar(args.rr)

    G = (GX, GY)
    remote_pk = decompress_point(args.remote_pk)

    # 1) pk = G * sk
    pk = scalar_mul(sk, G)
    must_eq("pk on curve", is_on_curve(pk), True)

    # 2) shared_secret = remote_pk * sk
    shared_secret = scalar_mul(sk, remote_pk)
    must_eq("shared secret on curve", is_on_curve(shared_secret), True)

    # 3) input masking arithmetic
    rr_point = scalar_mul(rr, G)
    t_point = point_add(shared_secret, point_neg(rr_point))
    final_share = point_add(rr_point, t_point)
    must_eq("final_share == shared_secret", final_share, shared_secret)

    # 4) MAC linearity on EC points
    mac_rr = scalar_mul(keyp, rr_point)
    mac_t = scalar_mul(keyp, t_point)
    mac_total = point_add(mac_rr, mac_t)
    expected_mac = scalar_mul(keyp, shared_secret)
    must_eq("mac_total == keyp * shared_secret", mac_total, expected_mac)

    print("\nIntermediate values (compressed):")
    print("pk                =", compress_point(pk))
    print("remote_pk         =", compress_point(remote_pk))
    print("shared_secret     =", compress_point(shared_secret))
    print("rr_point          =", compress_point(rr_point))
    print("t_point           =", compress_point(t_point))
    print("final_share       =", compress_point(final_share))
    print("mac_rr            =", compress_point(mac_rr))
    print("mac_t             =", compress_point(mac_t))
    print("mac_total         =", compress_point(mac_total))
    print("expected_mac      =", compress_point(expected_mac))

    print("\n[OK] single-party verification passed")


if __name__ == "__main__":
    main()
