#!/usr/bin/env python3
"""Cryptographically secure password generator (stdlib only).

Preserves the original idea -- ``secrets``-based generation with guaranteed
character classes -- and adds entropy reporting, ambiguous-character
exclusion, a non-interactive CLI, and validation that fails loudly instead
of silently downgrading length.

Generated passwords are printed once and never stored or transmitted.
"""
from __future__ import annotations

import argparse
import math
import secrets
import string
import sys

AMBIGUOUS = set("Il1O0|`'\"")
MIN_LENGTH, MAX_LENGTH = 8, 128


def character_pools(use_digits: bool = True, use_symbols: bool = True,
                    exclude_ambiguous: bool = False) -> list[str]:
    pools = [string.ascii_lowercase, string.ascii_uppercase]
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        # Shell/quote-hostile symbols removed; still 20+ symbols.
        pools.append("!@#$%^&*()-_=+[]{};:,.?")
    if exclude_ambiguous:
        pools = ["".join(c for c in p if c not in AMBIGUOUS) for p in pools]
    return [p for p in pools if p]


def entropy_bits(length: int, pool_size: int) -> float:
    """Upper-bound entropy: length * log2(pool). Guaranteed-class forcing
    reduces this slightly; treat as an estimate, not a promise."""
    if length <= 0 or pool_size <= 1:
        return 0.0
    return length * math.log2(pool_size)


def strength_label(bits: float) -> str:
    if bits < 50:
        return "weak"
    if bits < 80:
        return "fair"
    if bits < 110:
        return "strong"
    return "excellent"


def generate_password(length: int = 16, use_digits: bool = True,
                      use_symbols: bool = True,
                      exclude_ambiguous: bool = False) -> str:
    """Generate one password (original entry point, hardened)."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be {MIN_LENGTH}..{MAX_LENGTH}")
    pools = character_pools(use_digits, use_symbols, exclude_ambiguous)
    if length < len(pools):
        raise ValueError("length shorter than number of required classes")
    chars = [secrets.choice(pool) for pool in pools]  # guarantee each class
    alphabet = "".join(pools)
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate strong passwords locally. "
                                 "Nothing is stored or sent anywhere.")
    ap.add_argument("-n", "--count", type=int, default=1)
    ap.add_argument("-l", "--length", type=int, default=20)
    ap.add_argument("--no-digits", action="store_true")
    ap.add_argument("--no-symbols", action="store_true")
    ap.add_argument("--exclude-ambiguous", action="store_true",
                    help="drop Il1O0 etc. for passwords read aloud / typed")
    ap.add_argument("--show-entropy", action="store_true")
    args = ap.parse_args(argv)
    if not 1 <= args.count <= 100:
        ap.error("--count must be 1..100")
    try:
        passwords = [generate_password(args.length, not args.no_digits,
                                       not args.no_symbols, args.exclude_ambiguous)
                     for _ in range(args.count)]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for pwd in passwords:
        print(pwd)
    if args.show_entropy:
        pool = sum(len(p) for p in character_pools(
            not args.no_digits, not args.no_symbols, args.exclude_ambiguous))
        bits = entropy_bits(args.length, pool)
        print(f"# length={args.length} pool={pool} "
              f"entropy~{bits:.1f} bits ({strength_label(bits)})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
