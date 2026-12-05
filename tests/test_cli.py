"""CLI: 영문 Windows(cp1252) 콘솔에서도 한글 출력으로 죽지 않아야 한다 (첫 CI 의 windows 잡 실패 재발 방지)."""

import os
import subprocess
import sys

from helpers import ROOT


def _run(*args):
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=str(ROOT / "engine" / "python"))
    return subprocess.run([sys.executable, *args], cwd=ROOT, env=env, capture_output=True)


def test_cli_judge_on_cp1252_console():
    r = _run("-m", "jutong_check", "judge", "tests/fixtures/U-01/vuln-ssh-yes.json", "--rules", "rules")
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
    assert "취약".encode("utf-8") in r.stdout


def test_ci_scripts_on_cp1252_console():
    for args in (["tests/readonly_scan.py", "collectors/collect.sh"],
                 ["tests/check_secrets.py", "tests/fixtures/U-01/good-ssh-no.json"]):
        r = _run(*args)
        assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
