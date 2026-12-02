"""`cl.artifact-root`: harvest paths come from configuration, never from a silent default."""

from __future__ import annotations

from pathlib import Path

import pytest

from certledger.datapath import (
    CERTLEDGER_DATA_KEY,
    TRUSTATLAS_DATA_KEY,
    DataPathUnset,
    data_root,
    load_repo_env,
    trustatlas_root,
)


def test_an_env_file_names_both_roots(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text(
        "# comment\n"
        f"{CERTLEDGER_DATA_KEY}={tmp_path / 'ct'}\n"
        f'{TRUSTATLAS_DATA_KEY}="{tmp_path / "atlas"}"\n',
        encoding="utf-8",
    )
    monkeypatch.delenv(CERTLEDGER_DATA_KEY, raising=False)
    monkeypatch.delenv(TRUSTATLAS_DATA_KEY, raising=False)
    monkeypatch.setattr(
        "certledger.datapath.load_repo_env", lambda _path=None: load_repo_env(path=env)
    )
    assert data_root() == tmp_path / "ct"
    assert trustatlas_root() == tmp_path / "atlas"


def test_the_environment_overrides_the_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CERTLEDGER_DATA_KEY, str(tmp_path / "from-env"))
    monkeypatch.setattr(
        "certledger.datapath.load_repo_env",
        lambda _path=None: {CERTLEDGER_DATA_KEY: str(tmp_path / "from-file")},
    )
    assert data_root() == tmp_path / "from-env"


def test_an_unset_root_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(CERTLEDGER_DATA_KEY, raising=False)
    monkeypatch.setattr("certledger.datapath.load_repo_env", lambda _path=None: {})
    with pytest.raises(DataPathUnset):
        data_root()
