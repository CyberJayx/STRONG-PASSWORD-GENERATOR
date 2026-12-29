import math, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from passwordgenerator import (WORDLIST, generate_passphrase,
                               passphrase_entropy, check_password, main)

def test_wordlist_size_and_uniqueness():
    assert len(WORDLIST) >= 256
    assert len(set(WORDLIST)) == len(WORDLIST)

def test_passphrase_shape_and_membership():
    phrase = generate_passphrase(5)
    parts = phrase.split("-")
    assert len(parts) == 5
    assert all(p in WORDLIST for p in parts)

def test_passphrase_custom_words_and_separator():
    assert len(generate_passphrase(3, separator=" ").split(" ")) == 3
    with pytest.raises(ValueError): generate_passphrase(2)
    with pytest.raises(ValueError): generate_passphrase(13)

def test_passphrase_entropy_math():
    assert passphrase_entropy(5) == pytest.approx(5 * math.log2(len(WORDLIST)))
    assert passphrase_entropy(0) == 0.0

def test_check_below_mfa_floor():
    issues = check_password("short")
    assert any("below the 8-character minimum" in i for i in issues)

def test_check_between_mfa_and_single_factor_floors():
    issues = check_password("correcthor")  # 10 chars, no pattern issues
    assert len(issues) == 1
    assert "15-character floor" in issues[0]

def test_check_blocklist_and_context():
    assert any("blocklist" in i for i in check_password("password1"))
    issues = check_password("acme-correct-horse", context_words=["Acme"])
    assert any("context word" in i for i in issues)

def test_check_repetitive_and_sequential_patterns():
    assert any("repetitive" in i for i in check_password("aaaaaaaaaaaaaaa"))
    assert any("sequential" in i for i in check_password("xxabcdxxxxxxxxx"))
    assert any("sequential" in i for i in check_password("zzqwerzzzzzzzzz"))

def test_check_no_composition_rule_required():
    # Long all-lowercase passphrase: no digits/symbols/case, still clean.
    assert check_password("correct-horse-battery-staple") == []

def test_cli_check_reads_stdin(monkeypatch, capsys):
    import io
    monkeypatch.setattr(sys, "stdin", io.StringIO("password1\n"))
    assert main(["--check"]) == 1
    assert "blocklist" in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", io.StringIO("correct-horse-battery-staple\n"))
    assert main(["--check", "-"]) == 0
