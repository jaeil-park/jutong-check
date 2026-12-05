"""수집기 파일 형식: PS 5.1 은 BOM 없는 UTF-8 한글을 깨뜨리므로 BOM 필수, bash 는 LF."""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def test_ps1_has_utf8_bom_and_crlf():
    data = (ROOT / "collectors" / "collect.ps1").read_bytes()
    assert data.startswith(b"\xef\xbb\xbf"), "collect.ps1 은 UTF-8 BOM 으로 저장해야 PS 5.1 에서 한글이 안 깨진다"
    body = data[3:]
    assert b"\r\n" in body and body.count(b"\n") == body.count(b"\r\n"), "collect.ps1 은 CRLF"


def test_sh_is_lf_without_bom():
    data = (ROOT / "collectors" / "collect.sh").read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    assert b"\r" not in data, "collect.sh 에 CR 이 있으면 bash 가 오파싱한다"
    assert data.startswith(b"#!/usr/bin/env bash\n")


def _working_bash():
    """동작하는 bash 를 찾는다 (WSL 이 없는 Windows 의 System32 bash.exe 는 실패하므로 실제로 돌려 본다)."""
    for cand in ("bash", "C:/Program Files/Git/bin/bash.exe"):
        exe = shutil.which(cand) or (cand if Path(cand).exists() else None)
        if not exe:
            continue
        try:
            r = subprocess.run([exe, "-c", "echo ok"], capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and r.stdout.strip() == b"ok":
            return exe
    return None


def test_sh_syntax():
    bash = _working_bash()
    if bash is None:
        pytest.skip("동작하는 bash 없음")
    script = (ROOT / "collectors" / "collect.sh").read_bytes()
    r = subprocess.run([bash, "-n"], input=script, capture_output=True)
    assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
