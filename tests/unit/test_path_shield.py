"""Unit tests for ClientPathShield (POP_T_154 / POP_T_009)."""

from __future__ import annotations

from pathlib import Path

import pytest

from scp_verifier.shield import ClientPathShield, PathShieldError


def test_blocks_sensitive_secret_paths(tmp_path: Path) -> None:
    shield = ClientPathShield(allowed_roots=(tmp_path,))
    for name in (".env", ".env.production", "private.key", "cert.pem", "secrets.yaml"):
        with pytest.raises(PathShieldError):
            shield.validate_read(tmp_path / name)
        with pytest.raises(PathShieldError):
            shield.validate_write(tmp_path / name)


def test_blocks_writes_inside_public_repo_or_core(tmp_path: Path) -> None:
    fake_gitops = tmp_path / "GitOps"
    repo_root = fake_gitops / "shadow-cutover-parity-verifier"
    core_root = fake_gitops / "core"
    (repo_root / "src").mkdir(parents=True)
    (core_root / ".agents").mkdir(parents=True)

    shield = ClientPathShield(repo_root=repo_root, state_dir=tmp_path / "state")

    with pytest.raises(PathShieldError):
        shield.validate_write(repo_root / "data" / "dump.duckdb")

    with pytest.raises(PathShieldError):
        shield.validate_write(core_root / "dump.duckdb")


def test_allows_state_dir_operations_clientes_and_registered_tmp(tmp_path: Path) -> None:
    state_dir = tmp_path / "scp_state"
    safe_root = tmp_path / "work"
    shield = ClientPathShield(state_dir=state_dir, allowed_roots=(safe_root,))

    assert shield.validate_write(state_dir / "workloads" / "seed_42") == (
        state_dir / "workloads" / "seed_42"
    ).resolve()
    assert shield.validate_write(safe_root / "out.json") == (safe_root / "out.json").resolve()

    ops_client = tmp_path / "operations" / "Clientes" / "Acme" / "report.md"
    assert shield.validate_write(ops_client) == ops_client.resolve()
