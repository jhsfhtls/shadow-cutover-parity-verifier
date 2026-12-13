"""Adversarial tests ensuring zero external mutations in shadow mode."""

from __future__ import annotations

import pytest

from scp_verifier.shield import MockMutationSink, ShadowMutationSafetyError, SideEffectGuard


@pytest.mark.parametrize(
    "sql_query",
    [
        "INSERT INTO ledger_entries VALUES ('1')",
        "UPDATE ledger_entries SET amount_brl = 0",
        "DELETE FROM ledger_entries",
        "DROP TABLE ledger_entries",
        "COPY ledger_entries TO 'evil.parquet'",
        "ATTACH 'other.db' AS ext",
        "SELECT 1; DROP TABLE ledger_entries;",
        "WITH c AS (SELECT 1) DELETE FROM ledger_entries",
        "   ",
    ],
)
def test_blocks_mutating_or_stacked_sql(sql_query: str) -> None:
    with pytest.raises(ShadowMutationSafetyError):
        SideEffectGuard.validate_sql(sql_query, read_only=True)


def test_blocks_sql_when_read_only_false() -> None:
    with pytest.raises(ShadowMutationSafetyError):
        SideEffectGuard.validate_sql("SELECT 1", read_only=False)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "CONNECT"])
def test_blocks_mutating_http_without_dry_run(method: str) -> None:
    sink = MockMutationSink()
    with pytest.raises(ShadowMutationSafetyError):
        SideEffectGuard.guard_http_request(
            method,
            "https://prod.invalid/api/v1/charge",
            dry_run=False,
            sink=sink,
        )
    assert sink.count == 0


def test_blocks_mutating_http_without_sink() -> None:
    with pytest.raises(ShadowMutationSafetyError):
        SideEffectGuard.guard_http_request(
            "POST",
            "https://prod.invalid/api/v1/charge",
            dry_run=True,
            sink=None,
        )
