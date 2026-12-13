"""SideEffectGuard preventing external mutations during shadow replay."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock


class ShadowMutationSafetyError(RuntimeError):
    """Raised when shadow replay attempts an unguarded SQL or HTTP mutation."""


_SAFE_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "cookie", "set-cookie"}
)

_SQL_MUTATION_KEYWORDS: frozenset[str] = frozenset(
    {
        "insert",
        "update",
        "delete",
        "drop",
        "alter",
        "create",
        "truncate",
        "replace",
        "merge",
        "attach",
        "detach",
        "copy",
        "export",
        "import",
        "call",
        "pragma",
        "set",
        "vacuum",
        "grant",
        "revoke",
    }
)
_SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
_SQL_STRING_RE = re.compile(r"'(?:''|[^'])*'")
_SQL_TOKEN_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")


@dataclass(frozen=True, slots=True)
class MutationIntent:
    """Captured shadow-mode write intent that was intercepted before execution."""

    method: str
    url: str
    payload_sha256: str
    headers_sanitized: dict[str, str]
    dry_run: bool
    recorded_at_utc: str


class MockMutationSink:
    """Thread-safe sink recording intercepted shadow write intents."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._intents: list[MutationIntent] = []

    def record(self, intent: MutationIntent) -> MutationIntent:
        """Store a captured mutation intent without dispatching external side effects."""
        with self._lock:
            self._intents.append(intent)
        return intent

    @property
    def intents(self) -> tuple[MutationIntent, ...]:
        with self._lock:
            return tuple(self._intents)

    @property
    def count(self) -> int:
        with self._lock:
            return len(self._intents)

    def clear(self) -> None:
        with self._lock:
            self._intents.clear()


class SideEffectGuard:
    """Fail-closed safety barrier for shadow SQL queries and HTTP requests."""

    @staticmethod
    def _sanitize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
        if not headers:
            return {}
        sanitized: dict[str, str] = {}
        for key, value in headers.items():
            if key.lower() in _SENSITIVE_HEADERS:
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = value
        return sanitized

    @staticmethod
    def _hash_payload(body: bytes | str | None) -> str:
        if body is None:
            raw = b""
        elif isinstance(body, str):
            raw = body.encode("utf-8")
        else:
            raw = body
        return hashlib.sha256(raw).hexdigest()

    @staticmethod
    def validate_sql(query: str, *, read_only: bool) -> str:
        """Ensure SQL shadow execution is read-only and free of mutating statements."""
        if not read_only:
            raise ShadowMutationSafetyError(
                "Shadow SQL execution requires read_only=True."
            )

        stripped = query.strip()
        if not stripped:
            raise ShadowMutationSafetyError("Empty SQL query is not permitted in shadow mode.")

        without_comments = _SQL_COMMENT_RE.sub(" ", stripped)
        without_strings = _SQL_STRING_RE.sub("''", without_comments).strip()
        if without_strings.endswith(";"):
            without_strings = without_strings[:-1].strip()
        if ";" in without_strings:
            raise ShadowMutationSafetyError(
                "Stacked multi-statement SQL is forbidden in shadow mode."
            )

        tokens = [tok.lower() for tok in _SQL_TOKEN_RE.findall(without_strings)]
        if not tokens or tokens[0] not in {"select", "with"}:
            raise ShadowMutationSafetyError(
                "Shadow SQL queries must begin with SELECT or WITH."
            )

        forbidden = sorted(tok for tok in tokens if tok in _SQL_MUTATION_KEYWORDS)
        if forbidden:
            raise ShadowMutationSafetyError(
                f"Mutating SQL keyword(s) blocked in shadow mode: {', '.join(forbidden)}"
            )

        return stripped

    @classmethod
    def guard_http_request(
        cls,
        method: str,
        url: str,
        *,
        dry_run: bool,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
        sink: MockMutationSink | None = None,
    ) -> MutationIntent | None:
        """Gate HTTP shadow traffic; route mutations strictly to MockMutationSink."""
        normalized_method = method.strip().upper()
        if normalized_method in _SAFE_HTTP_METHODS:
            return None

        if normalized_method not in _MUTATING_HTTP_METHODS:
            raise ShadowMutationSafetyError(
                f"Unsupported HTTP method '{normalized_method}' blocked in shadow mode."
            )

        if not dry_run:
            raise ShadowMutationSafetyError(
                f"Mutating HTTP {normalized_method} to '{url}' blocked without dry_run=True."
            )

        if sink is None:
            raise ShadowMutationSafetyError(
                f"Mutating HTTP {normalized_method} to '{url}' requires a MockMutationSink."
            )

        intent = MutationIntent(
            method=normalized_method,
            url=url,
            payload_sha256=cls._hash_payload(body),
            headers_sanitized=cls._sanitize_headers(headers),
            dry_run=True,
            recorded_at_utc=datetime.now(tz=UTC).isoformat(),
        )
        return sink.record(intent)
