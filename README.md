# Strong Password Generator

Cryptographically secure password generation in pure Python (stdlib
only), plus a single-file offline web UI. Keeps the original idea —
`secrets`-based generation with guaranteed character classes — and adds
entropy reporting and honest validation.

**Nothing is stored or transmitted.** The CLI prints once; the web page
(`index.html`) generates locally with `crypto.getRandomValues` and works
fully offline. Open it from disk; no server, no network calls.

## Features
- `secrets` module (CSPRNG), never `random`
- Guaranteed lowercase + uppercase (+ digits/symbols unless disabled)
- Length 8–128, validated — invalid input errors instead of silently
  downgrading (the original quietly reset short lengths to 12)
- `--exclude-ambiguous` drops `Il1O0` for passwords read aloud/typed
- Shell/quote-hostile symbols removed from the pool
- Entropy estimate + strength label (`--show-entropy`)
- Web UI: length slider, class toggles, entropy meter, copy button,
  rejection sampling for unbiased picks, no storage of any kind

## Demo (real output — throwaway passwords, never use printed examples)
```console
$ python3 passwordgenerator.py -n 3 -l 20 --show-entropy
;bF6:Si4ET(_J$F[Fm&k
$&QKj#)&&6BBe3qq]*@v
m#=L+VM0OrSCKnJt$n0=
# length=20 pool=85 entropy~128.2 bits (excellent)
```

## Framework mapping
| Framework | Mapping |
|---|---|
| NIST SP 800-63B | Memorized-secret guidance: length over composition rules; unique per account; store in a manager |
| MITRE ATT&CK | Mitigates T1110 Brute Force / T1110.004 Credential Stuffing (unique, high-entropy secrets) |
| OWASP ASVS | V2 Authentication — strong, unique credentials |
| NIST CSF 2.0 | PR.AA-01 (identities/credentials managed) |

## Tests
```bash
pip install pytest && python -m pytest tests -q   # 14 tests
```
Covers length bounds, class guarantees over repeated runs, ambiguous
exclusion, uniqueness, and entropy maths.

## Limitations
- Entropy figure is an upper bound (`length × log2(pool)`); guaranteed-
  class forcing reduces it slightly.
- A generated password is only as safe as its storage — use a password
  manager and MFA; this tool deliberately keeps no copy.
- No passphrase/diceware mode yet; no breach-corpus check (that would
  require a network call, which this tool refuses by design).

## Author
Cyberjay — blue-team portfolio. Identity security starts with secrets
that are actually secret.
