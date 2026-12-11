#!/usr/bin/env python3
"""Independent reference implementation of the WC'86 MAC over
R = GF(2^8)[x]/(x^16+1), used to generate cross-language KAT vectors for
the Rust `omega-proto` crate. Deliberately written in a different style
(bit-manipulation, no lookup tables) so a shared conceptual bug is less
likely to hide in both.

Run: python3 tools/wc_ref.py  ->  prints the KAT vector(s)
"""
from __future__ import annotations

# GF(2^8) multiply, primitive poly 0x11b.
def gf256_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p

def ring_mul(a: list[int], b: list[int]) -> list[int]:
    full = [0] * 32
    for i in range(16):
        for j in range(16):
            full[i + j] ^= gf256_mul(a[i], b[j])
    return [full[i] ^ full[i + 16] for i in range(16)]

def wc_tag(k1: list[int], k2: list[int], msg: bytes) -> list[int]:
    s = [0] * 16
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        for i, byte in enumerate(chunk):
            s[i] ^= byte
    p = ring_mul(k1, s)
    return [p[i] ^ k2[i] for i in range(16)]

def main() -> None:
    k1 = list(range(16))
    k2 = list(reversed(range(16)))
    msg = b"The quick brown fox jumps over the lazy dog. 1234567890"
    tag = wc_tag(k1, k2, msg)
    print("K1 =", "".join(f"{x:02x}" for x in k1))
    print("K2 =", "".join(f"{x:02x}" for x in k2))
    print("MSG =", msg.hex())
    print("TAG =", "".join(f"{x:02x}" for x in tag))

if __name__ == "__main__":
    main()
