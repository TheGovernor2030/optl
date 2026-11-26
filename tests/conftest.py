import pytest


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("OPTL_WORKSPACE", str(tmp_path))
    return tmp_path


@pytest.fixture
def auto_approve(monkeypatch):
    monkeypatch.setenv("OPTL_AUTO_APPROVE", "1")
