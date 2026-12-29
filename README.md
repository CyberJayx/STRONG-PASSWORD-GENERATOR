# Strong Password Generator

Cryptographically secure password and passphrase generation in pure
Python (stdlib only), plus a single-file offline web UI. Keeps the
original idea, `secrets`-based generation with guaranteed character
classes, and adds entropy reporting, honest validation, and NIST
SP 800-63B-4 aligned passphrase generation and password checking.

**Nothing is stored or transmitted.** The CLI prints once; the web page
(`index.html`) generates locally with `crypto.getRandomValues` and works
fully offline. Open it from disk; no server, no network calls.

## Features
- `secrets` module (CSPRNG), never `random`
- Guaranteed lowercase + uppercase (+ digits/symbols unless disabled)
- Length 8-128, validated: invalid input errors instead of silently
  downgrading (the original quietly reset short lengths to 12)
- `--exclude-ambiguous` drops `Il1O0` for passwords read aloud/typed
- Shell/quote-hostile symbols removed from the pool
- Entropy estimate + strength label (`--show-entropy`)
- Passphrase mode (`--passphrase --words N`): words picked with
  `secrets.choice` from a built-in 256-word list, so entropy is exactly
  `words x log2(256)` = 8 bits per word
- Check mode (`--check`): screens a password against NIST SP 800-63B-4
  guidance. Reads one line from stdin by default so the password stays
  out of shell history
- Web UI: length slider, class toggles, entropy meter, copy button,
  rejection sampling for unbiased picks, no storage of any kind

## NIST SP 800-63B-4 alignment

SP 800-63B-4 (final, July 2025) memorized-secret guidance, and how this
tool maps to it:

| 800-63B-4 point | This tool |
|---|---|
| 15+ characters when the password is the only factor | `--check` flags anything under 15 as short for single-factor use |
| 8+ characters when MFA is also required | `--check` flags anything under 8 as below the minimum even with MFA |
| Accept at least 64 characters | Generator allows up to 128; passphrases run long by design |
| Screen against a blocklist of common/compromised passwords | Small built-in common-password blocklist in `--check` (demo scale, see Limitations) |
| No composition rules (no forced digit/symbol/case mixes) | `--check` imposes none: a long all-lowercase passphrase passes clean |
| Context-specific words should be rejected | `--check --context WORD` screens for names, usernames, service names |
| Length and memorability beat complexity theatre | Passphrase mode: 5 words = 40 bits, 6 words = 48 bits, 7 words = 56 bits |

Repetitive (`aaaaaaaaaaaaaaa`) and sequential (`abcd`, `1234`, `qwer`)
patterns are also flagged, since attackers try them early.

## Demo (real output, throwaway secrets, never use printed examples)
```console
$ python3 passwordgenerator.py -n 3 -l 20 --show-entropy
;bF6:Si4ET(_J$F[Fm&k
$&QKj#)&&6BBe3qq]*@v
m#=L+VM0OrSCKnJt$n0=
# length=20 pool=85 entropy~128.2 bits (excellent)

$ python3 passwordgenerator.py --passphrase --words 6 -n 2 --show-entropy
quiver-paper-desert-ferry-mint-quartz
galaxy-perfume-mango-tiger-cinder-plum
# words=6 wordlist=256 entropy=48.0 bits (weak)

$ printf 'password1\n' | python3 passwordgenerator.py --check
- short for single-factor use: 9 characters is under the 15-character floor; acceptable only when MFA is also required (NIST SP 800-63B-4)
- on the built-in common-password blocklist: choose something attackers will not try first

$ printf 'correct-horse-battery-staple\n' | python3 passwordgenerator.py --check --context acme
no issues found (length, blocklist, context and pattern checks passed; no composition rule is required)
```

The strength label is calibrated for character passwords, so a 6-word
passphrase reads "weak" next to a 20-character random string. That is
the honest comparison: use 6-7 words plus MFA for accounts that matter,
or a generated character password in a manager.

## Framework mapping
| Framework | Mapping |
|---|---|
| NIST SP 800-63B-4 | Memorized secrets: 15-char single-factor floor, 8 with MFA, blocklist screening, no composition rules |
| MITRE ATT&CK | Mitigates T1110 Brute Force / T1110.004 Credential Stuffing (unique, high-entropy secrets) |
| OWASP ASVS | V2 Authentication: strong, unique credentials |
| NIST CSF 2.0 | PR.AA-01 (identities/credentials managed) |

## Tests
```bash
pip install pytest && python -m pytest tests -q   # 24 tests
```
Covers length bounds, class guarantees over repeated runs, ambiguous
exclusion, uniqueness, entropy maths, passphrase shape and entropy, and
the NIST check rules. CI runs on Python 3.11 and 3.12
(`.github/workflows/tests.yml`).

## Limitations
- Character-password entropy is an upper bound (`length x log2(pool)`);
  guaranteed-class forcing reduces it slightly. Passphrase entropy is
  exact for the built-in list.
- The blocklist is a small built-in set of very common passwords, not a
  breach corpus. Real screening needs a maintained corpus; that would
  require data or a network call this tool refuses by design.
- A generated password is only as safe as its storage: use a password
  manager and MFA. This tool deliberately keeps no copy.

## Author
Cyberjay, blue-team portfolio. Identity security starts with secrets
that are actually secret.
