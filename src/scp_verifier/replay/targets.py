"""Isolated SQL and HTTP REST targets guarded by SideEffectGuard."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import duckdb
import httpx

from scp_verifier.shield.path_shield import ClientPathShield
from scp_verifier.shield.side_effect_guard import (
    MockMutationSink,
    MutationIntent,
    SideEffectGuard,
)


@dataclass(frozen=True, slots=True)
class SQLExecutionResult:
    """Read-only SQL execution output and measured latency."""

    target_name: str
    rows: tuple[dict[str, Any], ...]
    row_count: int
    elapsed_ms: float


@dataclass(frozen=True, slots=True)
class HTTPExecutionResult:
    """HTTP shadow execution output (or dry-run mutation interception)."""

    target_name: str
    status_code: int
    payload: dict[str, Any]
    elapsed_ms: float
    intercepted_mutation: MutationIntent | None = None


class SQLTarget:
    """Read-only DuckDB query target protected by ClientPathShield and SideEffectGuard."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        name: str,
        shield: ClientPathShield | None = None,
    ) -> None:
        active_shield = shield or ClientPathShield()
        self._db_path = active_shield.validate_read(db_path)
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    @property
    def db_path(self) -> Path:
        return self._db_path

    def execute(self, query: str) -> SQLExecutionResult:
        """Execute a validated read-only SQL query and return row dictionaries."""
        safe_sql = SideEffectGuard.validate_sql(query, read_only=True)
        started = time.perf_counter()
        conn = duckdb.connect(str(self._db_path), read_only=True)
        try:
            cursor = conn.execute(safe_sql)
            columns = [desc[0] for desc in (cursor.description or ())]
            raw_rows = cursor.fetchall()
        finally:
            conn.close()
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        mapped = tuple(dict(zip(columns, row, strict=True)) for row in raw_rows)
        return SQLExecutionResult(
            target_name=self._name,
            rows=mapped,
            row_count=len(mapped),
            elapsed_ms=elapsed_ms,
        )


class HTTPTarget:
    """HTTP REST shadow target routing mutating methods strictly to MockMutationSink."""

    def __init__(
        self,
        base_url: str,
        *,
        name: str,
        dry_run: bool = True,
        sink: MockMutationSink | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 5.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._name = name
        self._dry_run = dry_run
        self._sink = sink
        self._client = httpx.Client(
            base_url=self._base_url,
            transport=transport,
            timeout=timeout_sec,
        )

    @property
    def name(self) -> str:
        return self._name

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> HTTPTarget:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def send(
        self,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Mapping[str, Any] | None = None,
    ) -> HTTPExecutionResult:
        """Send a safe HTTP request or intercept a mutating request in MockMutationSink."""
        normalized_path = path if path.startswith("http") else f"/{path.lstrip('/')}"
        full_url = path if path.startswith("http") else f"{self._base_url}{normalized_path}"
        raw_body = (
            json.dumps(json_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if json_body is not None
            else None
        )

        started = time.perf_counter()
        intent = SideEffectGuard.guard_http_request(
            method,
            full_url,
            dry_run=self._dry_run,
            headers=headers,
            body=raw_body,
            sink=self._sink,
        )
        if intent is not None:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return HTTPExecutionResult(
                target_name=self._name,
                status_code=202,
                payload={
                    "dry_run_intercepted": True,
                    "method": intent.method,
                    "path": normalized_path,
                    "payload_sha256": intent.payload_sha256,
                },
                elapsed_ms=elapsed_ms,
                intercepted_mutation=intent,
            )

        response = self._client.request(method.upper(), normalized_path, headers=headers)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        try:
            parsed = response.json()
            payload = parsed if isinstance(parsed, dict) else {"data": parsed}
        except ValueError:
            payload = {"raw_text": response.text}

        return HTTPExecutionResult(
            target_name=self._name,
            status_code=response.status_code,
            payload=payload,
            elapsed_ms=elapsed_ms,
            intercepted_mutation=None,
        )
