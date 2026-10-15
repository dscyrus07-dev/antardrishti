from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def _ensure_elf_fixtures() -> None:
    if not (FIXTURES / "tiny_x64.elf").exists() or not (FIXTURES / "tiny_arm64.elf").exists():
        subprocess.run([sys.executable, str(FIXTURES / "make_elf.py")], check=True)


_ensure_elf_fixtures()


@pytest.fixture(scope="session")
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture()
def project(tmp_path, monkeypatch):
    from antardrishti.project import Project

    monkeypatch.setenv("ANTARDRISHTI_HOME", str(tmp_path / "home"))
    return Project(tmp_path / "home")


@pytest.fixture(scope="session")
def sample32():
    from antardrishti.analysis import analyze
    from antardrishti.binary import Binary

    b = Binary.load(FIXTURES / "sample32.exe")
    return analyze(b)


@pytest.fixture(scope="session")
def sample64():
    from antardrishti.analysis import analyze
    from antardrishti.binary import Binary

    b = Binary.load(FIXTURES / "sample64.exe")
    return analyze(b)


@pytest.fixture(scope="session")
def tiny_x64():
    from antardrishti.analysis import analyze
    from antardrishti.binary import Binary

    return analyze(Binary.load(FIXTURES / "tiny_x64.elf"))


def by_name(analysis, name):
    return next(f for f in analysis.functions.values() if f.name == name)
