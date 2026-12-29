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

# NIST SP 800-63B-4 (final, July 2025) memorized-secret floors:
# 15+ characters when the password is the only factor, 8+ when MFA is
# also required, accept at least 64, screen against a blocklist, and do
# not impose composition rules (no forced symbol/digit/case mixes).
NIST_SINGLE_FACTOR_MIN = 15
NIST_MFA_MIN = 8

# Built-in passphrase wordlist (256 common concrete words). Each word is
# picked independently with secrets.choice, so entropy is exactly
# words * log2(len(WORDLIST)).
WORDLIST = (
    "anchor apple arrow atlas autumn badge bamboo beacon berry birch "
    "blanket breeze bridge brook cabin cactus candle canyon carpet castle "
    "cedar chalk chapel cherry cinder circle citrus cliff clover cobalt "
    "comet copper coral cotton cougar creek cricket crystal cypress dagger "
    "daisy dawn delta desert diamond dolphin domino dragon drift dune "
    "eagle echo ember emerald falcon feather fern ferry fiddle fjord "
    "flame flint forest fossil fountain foxglove frost galaxy garden garnet "
    "glacier glade granite grape gravel grove harbor harvest hazel heron "
    "hickory hill hollow honey horizon hurricane iceberg icicle indigo iris "
    "island ivory jade jasmine juniper kettle lagoon lantern larch laurel "
    "lava lemon lighthouse lilac linden linen lion lizard lobster lotus "
    "lunar magnet magnolia mango maple marble marina meadow mesa meteor "
    "mint mirror mist monarch moon moss mountain mulberry nectar needle "
    "nightingale nutmeg oak oasis ocean olive onyx opal orchard orchid "
    "osprey otter owl pagoda palm panda paper parachute park pebble pecan "
    "pelican pepper perfume petal pine pioneer plateau plum polar pond "
    "poplar poppy prairie prism puddle pumpkin quartz quiver rabbit raccoon "
    "rain raven reed reef ridge river robin rocket rosewood rowan ruby "
    "saffron sage sail salmon sand sapphire satellite savanna scarlet sequoia "
    "shadow shell shore sierra silver sky slate snow solar sparrow "
    "spice spider spring spruce star stone storm stream summit sun "
    "sunset surf swallow talon tangerine temple thistle thunder tide tiger "
    "timber topaz torch trail tulip tundra turtle twilight umber valley "
    "vanilla velvet venture violet violin volcano walnut waterfall wave wax "
    "willow wind winter wisteria wolf wonder woodland wool yarn yellow "
    "yonder zephyr zinc zircon"
).split()

# Small built-in blocklist of very common passwords (screening demo, not
# a breach corpus; NIST SP 800-63B-4 expects blocklist screening).
COMMON_PASSWORDS = frozenset({
    "123456", "123456789", "12345678", "12345", "1234567", "qwerty",
    "password", "password1", "1234567890", "111111", "123123", "abc123",
    "1234", "iloveyou", "1q2w3e4r", "000000", "qwerty123", "zaq12wsx",
    "dragon", "sunshine", "princess", "letmein", "654321", "monkey",
    "27653", "1qaz2wsx", "123321", "qwertyuiop", "superman", "asdfghjkl",
    "football", "baseball", "welcome", "login", "admin", "passw0rd",
    "shadow", "master", "killer", "hunter", "charlie", "aa123456",
    "donald", "freedom", "whatever", "trustno1", "starwars",
})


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


def passphrase_entropy(words: int) -> float:
    """Exact entropy of a passphrase: words * log2(wordlist size)."""
    if words <= 0:
        return 0.0
    return words * math.log2(len(WORDLIST))


def generate_passphrase(words: int = 5, separator: str = "-") -> str:
    """Generate a passphrase of ``words`` words from the built-in list.

    Five words from a 256-word list give 40 bits and, at typical word
    lengths, clear the NIST SP 800-63B-4 15-character single-factor
    floor while staying typeable. Use 6+ words for high-value accounts.
    """
    if not 3 <= words <= 12:
        raise ValueError("words must be 3..12")
    return separator.join(secrets.choice(WORDLIST) for _ in range(words))


_SEQUENCES = (
    string.ascii_lowercase,
    string.digits,
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def _has_sequence(lowered: str, run: int = 4) -> bool:
    for seq in _SEQUENCES:
        for candidate in (seq, seq[::-1]):
            if any(candidate[i:i + run] in lowered
                   for i in range(len(candidate) - run + 1)):
                return True
    return False


def check_password(pwd: str, context_words: list[str] | None = None) -> list[str]:
    """Return NIST SP 800-63B-4 style issues with ``pwd`` (empty = clean).

    Length, blocklist, context and pattern screening only. There is no
    composition-rule requirement: a long all-lowercase passphrase passes
    without digits, symbols or mixed case, exactly as 800-63B-4 intends.
    """
    issues: list[str] = []
    lowered = pwd.lower()
    if len(pwd) < NIST_MFA_MIN:
        issues.append(
            f"too short: {len(pwd)} characters is below the "
            f"{NIST_MFA_MIN}-character minimum even with MFA "
            "(NIST SP 800-63B-4)")
    elif len(pwd) < NIST_SINGLE_FACTOR_MIN:
        issues.append(
            f"short for single-factor use: {len(pwd)} characters is "
            f"under the {NIST_SINGLE_FACTOR_MIN}-character floor; "
            "acceptable only when MFA is also required "
            "(NIST SP 800-63B-4)")
    if lowered in COMMON_PASSWORDS:
        issues.append("on the built-in common-password blocklist: "
                      "choose something attackers will not try first")
    for word in context_words or []:
        w = word.strip().lower()
        if len(w) >= 3 and w in lowered:
            issues.append(f"contains context word {word!r}: avoid names, "
                          "usernames and service names in passwords")
    if any(pwd[i] == pwd[i + 1] == pwd[i + 2] == pwd[i + 3]
           for i in range(len(pwd) - 3)):
        issues.append("repetitive pattern: four or more identical "
                      "characters in a row")
    elif len(pwd) >= 6 and pwd[:len(pwd) // 2] * 2 == pwd[:len(pwd) // 2 * 2] \
            and len(set(pwd)) <= len(pwd) // 2:
        issues.append("repetitive pattern: the password repeats itself")
    if _has_sequence(lowered):
        issues.append("sequential pattern: keyboard or alphabet runs "
                      "like abcd, 1234 or qwer are guessed early")
    return issues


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
    ap.add_argument("--passphrase", action="store_true",
                    help="generate passphrases from the built-in wordlist "
                         "instead of character passwords")
    ap.add_argument("--words", type=int, default=5,
                    help="words per passphrase (3..12, default 5)")
    ap.add_argument("--check", nargs="?", const="-", default=None,
                    metavar="PASSWORD",
                    help="check a password against NIST SP 800-63B-4 "
                         "guidance. With no value (or '-') it reads one "
                         "line from stdin, which keeps the password out "
                         "of shell history; passing it as a value does "
                         "not, so prefer stdin")
    ap.add_argument("--context", action="append", default=[],
                    metavar="WORD",
                    help="context word to screen for in --check mode "
                         "(repeatable, comma-separated values accepted)")
    args = ap.parse_args(argv)
    if not 1 <= args.count <= 100:
        ap.error("--count must be 1..100")
    if args.check is not None:
        if args.check == "-":
            pwd = sys.stdin.readline().rstrip("\r\n")
        else:
            print("warning: password passed as an argument lands in "
                  "shell history; pipe it via stdin instead",
                  file=sys.stderr)
            pwd = args.check
        context = [w for group in args.context for w in group.split(",")]
        issues = check_password(pwd, context)
        if issues:
            for issue in issues:
                print(f"- {issue}")
            return 1
        print("no issues found (length, blocklist, context and pattern "
              "checks passed; no composition rule is required)")
        return 0
    try:
        if args.passphrase:
            passwords = [generate_passphrase(args.words)
                         for _ in range(args.count)]
        else:
            passwords = [generate_password(args.length, not args.no_digits,
                                           not args.no_symbols,
                                           args.exclude_ambiguous)
                         for _ in range(args.count)]
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for pwd in passwords:
        print(pwd)
    if args.show_entropy:
        if args.passphrase:
            bits = passphrase_entropy(args.words)
            print(f"# words={args.words} wordlist={len(WORDLIST)} "
                  f"entropy={bits:.1f} bits ({strength_label(bits)})",
                  file=sys.stderr)
        else:
            pool = sum(len(p) for p in character_pools(
                not args.no_digits, not args.no_symbols,
                args.exclude_ambiguous))
            bits = entropy_bits(args.length, pool)
            print(f"# length={args.length} pool={pool} "
                  f"entropy~{bits:.1f} bits ({strength_label(bits)})",
                  file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
