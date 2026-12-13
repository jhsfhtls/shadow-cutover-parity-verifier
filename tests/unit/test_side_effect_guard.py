"""Unit tests for SideEffectGuard safe paths and MockMutationSink."""

from __future__ import annotations

from scp_verifier.shield import MockMutationSink, SideEffectGuard


def test_allows_read_only_select_and_cte() -> None:
    q1 = SideEffectGuard.validate_sql(
        "SELECT entry_id, amount_brl FROM ledger_entries;", read_only=True
    )
    q2 = SideEffectGuard.validate_sql(
        "WITH agg AS (SELECT account_id FROM ledger_entries) SELECT * FROM agg",
        read_only=True,
    )
    assert q1.startswith("SELECT")
    assert q2.startswith("WITH")


def test_allows_safe_http_methods_without_sink() -> None:
    for method in ("GET", "HEAD", "OPTIONS", "get"):
        assert SideEffectGuard.guard_http_request(
            method, "https://example.invalid/api/v1/ledger/1", dry_run=False
        ) is None


def test_routes_dry_run_mutations_to_sink_with_redacted_headers() -> None:
    sink = MockMutationSink()
    intent = SideEffectGuard.guard_http_request(
        "POST",
        "https://candidate.invalid/api/v1/charge",
        dry_run=True,
        headers={
            "Authorization": "Bearer super-secret-token",
            "X-API-Key": "secret-key",
            "Content-Type": "application/json",
        },
        body='{"amount_brl":"100.0000"}',
        sink=sink,
    )
    assert intent is not None
    assert sink.count == 1
    assert intent.method == "POST"
    assert intent.dry_run is True
    assert intent.headers_sanitized["Authorization"] == "[REDACTED]"
    assert intent.headers_sanitized["X-API-Key"] == "[REDACTED]"
    assert intent.headers_sanitized["Content-Type"] == "application/json"
    assert len(intent.payload_sha256) == 64
