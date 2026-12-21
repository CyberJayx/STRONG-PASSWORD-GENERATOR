import string, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
from passwordgenerator import (generate_password, entropy_bits, strength_label,
                               character_pools)

def test_length(): assert len(generate_password(20)) == 20
def test_min_length_ok(): assert len(generate_password(8)) == 8
def test_too_short():
    with pytest.raises(ValueError): generate_password(7)
def test_too_long():
    with pytest.raises(ValueError): generate_password(129)
def test_has_all_classes():
    for _ in range(50):
        p = generate_password(16)
        assert any(c.islower() for c in p) and any(c.isupper() for c in p)
        assert any(c.isdigit() for c in p) and any(c in "!@#$%^&*()-_=+[]{};:,.?" for c in p)
def test_no_digits(): assert not any(c.isdigit() for c in generate_password(24, use_digits=False))
def test_no_symbols():
    p = generate_password(24, use_symbols=False)
    assert all(c.isalnum() for c in p)
def test_exclude_ambiguous():
    for _ in range(50):
        assert not (set(generate_password(24, exclude_ambiguous=True)) & set("Il1O0"))
def test_unique_outputs():
    assert len({generate_password(20) for _ in range(100)}) == 100
def test_entropy_math(): assert entropy_bits(10, 64) == pytest.approx(60.0)
def test_entropy_zero(): assert entropy_bits(0, 64) == 0.0
def test_labels():
    assert [strength_label(b) for b in (10, 60, 90, 130)] == \
           ["weak", "fair", "strong", "excellent"]
def test_pool_sizes():
    pools = character_pools()
    assert [len(p) for p in pools[:3]] == [26, 26, 10]
def test_no_shell_hostile_symbols():
    assert not (set("".join(character_pools())) & set("'\"`\\|<>"))
