from patcher.core import patch, scan, verify

BAD = """import yaml, subprocess
data = yaml.load(text)
subprocess.run(cmd, shell=True)
eval(expr)
"""


def test_scan_finds_all_rules():
    assert [f.rule for f in scan(BAD)] == ["unsafe-yaml-load", "shell-true", "eval-call"]


def test_patch_is_verified_and_limited():
    fixed = patch(BAD)
    assert "yaml.safe_load(text)" in fixed
    assert verify(fixed)
    assert "shell=True" in fixed


def test_clean_code_is_unchanged():
    code = "import yaml\nyaml.safe_load('a: 1')\n"
    assert scan(code) == []
    assert patch(code) == code
