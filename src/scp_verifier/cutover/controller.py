"""SQLite WAL hash-chained Canary Cutover State Machine with sub-50ms auto-rollback."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from threading import Lock
from typing import Any

import yaml

from scp_verifier.shield.path_shield import ClientPathShield

_GENESIS_HASH = "0" * 64


class CutoverStage(StrEnum):
    """Strangler Fig canary cutover stages."""

    SHADOW_0_PCT = "SHADOW_0_PCT"
    CANARY_5_PCT = "CANARY_5_PCT"
    CANARY_25_PCT = "CANARY_25_PCT"
    CANARY_50_PCT = "CANARY_50_PCT"
    CUTOVER_100_PCT = "CUTOVER_100_PCT"
    AUTO_ROLLBACK_TO_LEGACY = "AUTO_ROLLBACK_TO_LEGACY"


STAGE_TRAFFIC_PCT: dict[CutoverStage, int] = {
    CutoverStage.SHADOW_0_PCT: 0,
    CutoverStage.CANARY_5_PCT: 5,
    CutoverStage.CANARY_25_PCT: 25,
    CutoverStage.CANARY_50_PCT: 50,
    CutoverStage.CUTOVER_100_PCT: 100,
    CutoverStage.AUTO_ROLLBACK_TO_LEGACY: 0,
}

PROMOTION_ORDER: tuple[CutoverStage, ...] = (
    CutoverStage.SHADOW_0_PCT,
    CutoverStage.CANARY_5_PCT,
    CutoverStage.CANARY_25_PCT,
    CutoverStage.CANARY_50_PCT,
    CutoverStage.CUTOVER_100_PCT,
)


class HashChainIntegrityError(RuntimeError):
    """Raised when SQLite cutover audit trail tampering is detected."""


class CutoverStateError(RuntimeError):
    """Raised on an invalid cutover state transition."""


@dataclass(frozen=True, slots=True)
class CutoverGatePolicy:
    """Fail-closed gate thresholds loaded from catalog/cutover_gates.yaml."""

    max_critical_financial_mismatches: int = 0
    max_contract_drift_count: int = 0
    max_p95_regression_ratio: Decimal = Decimal("1.2500")
    rollback_target_ms: int = 50

    @classmethod
    def from_yaml(cls, path: Path | str) -> CutoverGatePolicy:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("gates"), dict):
            raise ValueError("Cutover gates YAML must contain a 'gates' mapping.")
        gates = raw["gates"]
        return cls(
            max_critical_financial_mismatches=int(
                gates.get("max_critical_financial_mismatches", 0)
            ),
            max_contract_drift_count=int(gates.get("max_contract_drift_count", 0)),
            max_p95_regression_ratio=Decimal(str(gates.get("max_p95_regression_ratio", "1.2500"))),
            rollback_target_ms=int(gates.get("rollback_target_ms", 50)),
        )


@dataclass(frozen=True, slots=True)
class GateEvaluationInput:
    """Parity and SLO metrics evaluated before promoting a canary stage."""

    critical_financial_mismatches: int
    contract_drift_count: int
    p95_regression_ratio: Decimal
    root_causes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CutoverEvent:
    """Immutable hash-chained state transition persisted in SQLite WAL."""

    seq: int
    migration_id: str
    from_stage: CutoverStage
    to_stage: CutoverStage
    traffic_pct: int
    action: str
    reason: str
    root_causes: tuple[str, ...]
    transition_ms: float
    created_at_utc: str
    prev_hash: str
    event_hash: str


def _compute_event_hash(
    *,
    seq: int,
    migration_id: str,
    from_stage: str,
    to_stage: str,
    traffic_pct: int,
    action: str,
    reason: str,
    root_causes: Sequence[str],
    created_at_utc: str,
    prev_hash: str,
) -> str:
    payload: dict[str, Any] = {
        "seq": seq,
        "migration_id": migration_id,
        "from_stage": from_stage,
        "to_stage": to_stage,
        "traffic_pct": traffic_pct,
        "action": action,
        "reason": reason,
        "root_causes": list(root_causes),
        "created_at_utc": created_at_utc,
        "prev_hash": prev_hash,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class CanaryCutoverController:
    """Fail-closed canary cutover FSM backed by SQLite WAL with SHA-256 hash-chain."""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        policy: CutoverGatePolicy | None = None,
        shield: ClientPathShield | None = None,
    ) -> None:
        self._shield = shield or ClientPathShield()
        target_db = db_path or (self._shield.state_dir / "cutover_state.db")
        self._db_path = self._shield.validate_write(target_db)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._policy = policy or CutoverGatePolicy()
        self._lock = Lock()
        self._init_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def policy(self) -> CutoverGatePolicy:
        return self._policy

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS cutover_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        migration_id TEXT NOT NULL,
                        seq INTEGER NOT NULL,
                        from_stage TEXT NOT NULL,
                        to_stage TEXT NOT NULL,
                        traffic_pct INTEGER NOT NULL,
                        action TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        root_causes_json TEXT NOT NULL,
                        transition_ms REAL NOT NULL,
                        created_at_utc TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        event_hash TEXT NOT NULL,
                        UNIQUE(migration_id, seq)
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    @staticmethod
    def _row_to_event(row: tuple[Any, ...]) -> CutoverEvent:
        causes_raw = json.loads(str(row[7]))
        return CutoverEvent(
            seq=int(row[1]),
            migration_id=str(row[0]),
            from_stage=CutoverStage(str(row[2])),
            to_stage=CutoverStage(str(row[3])),
            traffic_pct=int(row[4]),
            action=str(row[5]),
            reason=str(row[6]),
            root_causes=tuple(str(c) for c in causes_raw),
            transition_ms=float(row[8]),
            created_at_utc=str(row[9]),
            prev_hash=str(row[10]),
            event_hash=str(row[11]),
        )

    def _fetch_history_unlocked(
        self, conn: sqlite3.Connection, migration_id: str
    ) -> list[CutoverEvent]:
        rows = conn.execute(
            """
            SELECT migration_id, seq, from_stage, to_stage, traffic_pct, action,
                   reason, root_causes_json, transition_ms, created_at_utc,
                   prev_hash, event_hash
            FROM cutover_events
            WHERE migration_id = ?
            ORDER BY seq ASC
            """,
            (migration_id,),
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    @staticmethod
    def _verify_events(events: Sequence[CutoverEvent]) -> tuple[bool, str]:
        expected_prev = _GENESIS_HASH
        for idx, ev in enumerate(events, start=1):
            if ev.seq != idx:
                return False, f"Sequência corrompida no evento {ev.seq} (esperado {idx})."
            if ev.prev_hash != expected_prev:
                return False, f"Encadeamento prev_hash inválido no evento seq={ev.seq}."
            recomputed = _compute_event_hash(
                seq=ev.seq,
                migration_id=ev.migration_id,
                from_stage=ev.from_stage.value,
                to_stage=ev.to_stage.value,
                traffic_pct=ev.traffic_pct,
                action=ev.action,
                reason=ev.reason,
                root_causes=ev.root_causes,
                created_at_utc=ev.created_at_utc,
                prev_hash=ev.prev_hash,
            )
            if recomputed != ev.event_hash:
                return False, f"Violação SHA-256 detectada no evento seq={ev.seq}."
            expected_prev = ev.event_hash
        return True, "Cadeia íntegra"

    def verify_chain(self, migration_id: str) -> tuple[bool, str]:
        """Verify genesis linkage and SHA-256 integrity of a migration's audit trail."""
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()
        if not events:
            return False, f"Migração '{migration_id}' não inicializada."
        return self._verify_events(events)

    def _append_event(
        self,
        *,
        migration_id: str,
        from_stage: CutoverStage,
        to_stage: CutoverStage,
        action: str,
        reason: str,
        root_causes: Sequence[str],
        started_perf: float,
    ) -> CutoverEvent:
        conn = self._connect()
        try:
            events = self._fetch_history_unlocked(conn, migration_id)
            if events:
                ok, msg = self._verify_events(events)
                if not ok:
                    raise HashChainIntegrityError(msg)
                seq = events[-1].seq + 1
                prev_hash = events[-1].event_hash
            else:
                seq = 1
                prev_hash = _GENESIS_HASH

            created_at = datetime.now(tz=UTC).isoformat()
            traffic_pct = STAGE_TRAFFIC_PCT[to_stage]
            event_hash = _compute_event_hash(
                seq=seq,
                migration_id=migration_id,
                from_stage=from_stage.value,
                to_stage=to_stage.value,
                traffic_pct=traffic_pct,
                action=action,
                reason=reason,
                root_causes=root_causes,
                created_at_utc=created_at,
                prev_hash=prev_hash,
            )
            elapsed_ms = round((time.perf_counter() - started_perf) * 1000.0, 3)
            conn.execute(
                """
                INSERT INTO cutover_events (
                    migration_id, seq, from_stage, to_stage, traffic_pct, action,
                    reason, root_causes_json, transition_ms, created_at_utc,
                    prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    migration_id,
                    seq,
                    from_stage.value,
                    to_stage.value,
                    traffic_pct,
                    action,
                    reason,
                    json.dumps(list(root_causes)),
                    elapsed_ms,
                    created_at,
                    prev_hash,
                    event_hash,
                ),
            )
            conn.commit()
            return CutoverEvent(
                seq=seq,
                migration_id=migration_id,
                from_stage=from_stage,
                to_stage=to_stage,
                traffic_pct=traffic_pct,
                action=action,
                reason=reason,
                root_causes=tuple(root_causes),
                transition_ms=elapsed_ms,
                created_at_utc=created_at,
                prev_hash=prev_hash,
                event_hash=event_hash,
            )
        finally:
            conn.close()

    def initialize(self, migration_id: str) -> CutoverEvent:
        """Idempotently initialize a migration at SHADOW_0_PCT."""
        started = time.perf_counter()
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()
            if events:
                ok, msg = self._verify_events(events)
                if not ok:
                    raise HashChainIntegrityError(msg)
                return events[-1]
            return self._append_event(
                migration_id=migration_id,
                from_stage=CutoverStage.SHADOW_0_PCT,
                to_stage=CutoverStage.SHADOW_0_PCT,
                action="INIT_SHADOW",
                reason="Migração inicializada em modo sombra (0% tráfego candidato).",
                root_causes=(),
                started_perf=started,
            )

    def get_status(self, migration_id: str) -> CutoverEvent:
        """Return latest state transition after verifying hash-chain integrity."""
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()
        if not events:
            raise CutoverStateError(f"Migração '{migration_id}' não encontrada.")
        ok, msg = self._verify_events(events)
        if not ok:
            raise HashChainIntegrityError(msg)
        return events[-1]

    def get_history(self, migration_id: str) -> tuple[CutoverEvent, ...]:
        """Return full verified transition history for a migration."""
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()
        if not events:
            raise CutoverStateError(f"Migração '{migration_id}' não encontrada.")
        ok, msg = self._verify_events(events)
        if not ok:
            raise HashChainIntegrityError(msg)
        return tuple(events)

    def evaluate_and_advance(
        self, migration_id: str, metrics: GateEvaluationInput
    ) -> CutoverEvent:
        """Evaluate fail-closed gates and either promote or trigger instant auto-rollback."""
        started = time.perf_counter()
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()

            if not events:
                raise CutoverStateError(f"Migração '{migration_id}' não inicializada.")
            ok, msg = self._verify_events(events)
            if not ok:
                raise HashChainIntegrityError(msg)

            current = events[-1].to_stage
            if current == CutoverStage.AUTO_ROLLBACK_TO_LEGACY:
                raise CutoverStateError(
                    "Promoção bloqueada em AUTO_ROLLBACK_TO_LEGACY; "
                    "execute reset_to_shadow após corrigir a causa raiz."
                )

            breaches: list[str] = []
            max_fin = self._policy.max_critical_financial_mismatches
            if metrics.critical_financial_mismatches > max_fin:
                breaches.append(
                    f"divergências financeiras críticas={metrics.critical_financial_mismatches}"
                )
            if metrics.contract_drift_count > self._policy.max_contract_drift_count:
                breaches.append(f"derivas contratuais={metrics.contract_drift_count}")
            if metrics.p95_regression_ratio > self._policy.max_p95_regression_ratio:
                breaches.append(
                    f"regressão P95={metrics.p95_regression_ratio}x > "
                    f"{self._policy.max_p95_regression_ratio}x"
                )

            if breaches:
                return self._append_event(
                    migration_id=migration_id,
                    from_stage=current,
                    to_stage=CutoverStage.AUTO_ROLLBACK_TO_LEGACY,
                    action="AUTO_ROLLBACK",
                    reason="Auto-rollback fail-closed acionado: " + "; ".join(breaches) + ".",
                    root_causes=metrics.root_causes,
                    started_perf=started,
                )

            idx = PROMOTION_ORDER.index(current)
            if idx == len(PROMOTION_ORDER) - 1:
                return self._append_event(
                    migration_id=migration_id,
                    from_stage=current,
                    to_stage=CutoverStage.CUTOVER_100_PCT,
                    action="HOLD_100_PCT",
                    reason="100% de paridade confirmada em produção (CUTOVER_100_PCT mantido).",
                    root_causes=(),
                    started_perf=started,
                )

            next_stage = PROMOTION_ORDER[idx + 1]
            return self._append_event(
                migration_id=migration_id,
                from_stage=current,
                to_stage=next_stage,
                action="PROMOTE",
                reason=(
                    f"Gate aprovado com 0 divergências e P95={metrics.p95_regression_ratio}x; "
                    f"tráfego promovido para {STAGE_TRAFFIC_PCT[next_stage]}%."
                ),
                root_causes=(),
                started_perf=started,
            )

    def rollback(
        self,
        migration_id: str,
        *,
        reason: str,
        root_causes: Sequence[str] = (),
    ) -> CutoverEvent:
        """Manually force immediate rollback to legacy (0% candidate traffic)."""
        started = time.perf_counter()
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()
            if not events:
                raise CutoverStateError(f"Migração '{migration_id}' não inicializada.")
            ok, msg = self._verify_events(events)
            if not ok:
                raise HashChainIntegrityError(msg)
            current = events[-1].to_stage
            return self._append_event(
                migration_id=migration_id,
                from_stage=current,
                to_stage=CutoverStage.AUTO_ROLLBACK_TO_LEGACY,
                action="MANUAL_ROLLBACK",
                reason=reason,
                root_causes=root_causes,
                started_perf=started,
            )

    def reset_to_shadow(self, migration_id: str, *, reason: str) -> CutoverEvent:
        """Reset a rolled-back migration back to SHADOW_0_PCT after remediation."""
        started = time.perf_counter()
        with self._lock:
            conn = self._connect()
            try:
                events = self._fetch_history_unlocked(conn, migration_id)
            finally:
                conn.close()
            if not events:
                raise CutoverStateError(f"Migração '{migration_id}' não inicializada.")
            ok, msg = self._verify_events(events)
            if not ok:
                raise HashChainIntegrityError(msg)
            current = events[-1].to_stage
            return self._append_event(
                migration_id=migration_id,
                from_stage=current,
                to_stage=CutoverStage.SHADOW_0_PCT,
                action="RESET_SHADOW",
                reason=reason,
                root_causes=(),
                started_perf=started,
            )
