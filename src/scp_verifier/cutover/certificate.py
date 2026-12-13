"""Offline-verifiable SHA-256 Parity Certificate (JSON + PT-BR Executive Markdown)."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from scp_verifier.cutover.controller import CanaryCutoverController, CutoverStage
from scp_verifier.shield.path_shield import ClientPathShield


@dataclass(frozen=True, slots=True)
class ParityCertificate:
    """Signed executive go-live readiness dossier."""

    migration_id: str
    status: str
    current_stage: str
    traffic_pct: int
    rows_verified: int
    api_requests_verified: int
    critical_financial_mismatches: int
    contract_drift_count: int
    p95_regression_ratio: str
    chain_head_hash: str
    chain_verified: bool
    issued_at_utc: str
    certificate_sha256: str


def _unsigned_payload_hash(unsigned: Mapping[str, Any]) -> str:
    encoded = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_certificate_offline(payload: Mapping[str, Any]) -> bool:
    """Verify SHA-256 certificate integrity offline using constant-time comparison."""
    declared = payload.get("certificate_sha256")
    if not isinstance(declared, str) or len(declared) != 64:
        return False
    unsigned = {k: v for k, v in payload.items() if k != "certificate_sha256"}
    expected = _unsigned_payload_hash(unsigned)
    return hmac.compare_digest(declared, expected)


def _render_markdown_pt_br(
    cert: ParityCertificate,
    root_causes: Sequence[str],
    history_len: int,
) -> str:
    status_badge = "APROVADO PARA CUTOVER (GO-LIVE)" if cert.status == "APPROVED_FOR_CUTOVER" else (
        "BLOQUEADO / ROLLBACK OBRIGATÓRIO"
    )
    causes_block = (
        "\n".join(f"- `{cause}`" for cause in root_causes)
        if root_causes
        else "- Nenhuma divergência registrada."
    )
    chain_state = "ÍNTEGRA" if cert.chain_verified else "VIOLADA"
    return (
        f"# Certificado Executivo de Paridade para Cutover — `{cert.migration_id}`\n\n"
        f"- **Parecer:** **{status_badge}** (`{cert.status}`)\n"
        f"- **Estágio Atual:** `{cert.current_stage}` (`{cert.traffic_pct}%` no candidato)\n"
        f"- **Linhas SQL Verificadas (`DECIMAL(18,4)`):** `{cert.rows_verified}`\n"
        f"- **Requisições REST Verificadas:** `{cert.api_requests_verified}`\n"
        f"- **Divergências Financeiras Críticas:** `{cert.critical_financial_mismatches}`\n"
        f"- **Derivas Contratuais:** `{cert.contract_drift_count}`\n"
        f"- **Razão de Latência P95:** `{cert.p95_regression_ratio}x`\n"
        f"- **Integridade da Hash-Chain SQLite WAL:** `{chain_state}` "
        f"({history_len} eventos | head `{cert.chain_head_hash[:16]}...`)\n"
        f"- **Emitido em (UTC):** `{cert.issued_at_utc}`\n"
        f"- **Assinatura SHA-256:** `{cert.certificate_sha256}`\n\n"
        f"## Causas Raiz Registradas\n{causes_block}\n"
    )


def generate_parity_certificate(
    controller: CanaryCutoverController,
    *,
    migration_id: str,
    rows_verified: int,
    api_requests_verified: int,
    critical_financial_mismatches: int,
    contract_drift_count: int,
    p95_regression_ratio: Decimal,
    root_causes: Sequence[str] = (),
) -> tuple[ParityCertificate, dict[str, Any], str]:
    """Build and sign a SHA-256 Parity Certificate from verified cutover state."""
    chain_ok, _ = controller.verify_chain(migration_id)
    history = controller.get_history(migration_id)
    latest = history[-1]

    approved = (
        chain_ok
        and latest.to_stage == CutoverStage.CUTOVER_100_PCT
        and critical_financial_mismatches == 0
        and contract_drift_count == 0
    )
    status = "APPROVED_FOR_CUTOVER" if approved else "BLOCKED_ROLLBACK_REQUIRED"
    issued_at = datetime.now(tz=UTC).isoformat()

    unsigned: dict[str, Any] = {
        "migration_id": migration_id,
        "status": status,
        "current_stage": latest.to_stage.value,
        "traffic_pct": latest.traffic_pct,
        "rows_verified": rows_verified,
        "api_requests_verified": api_requests_verified,
        "critical_financial_mismatches": critical_financial_mismatches,
        "contract_drift_count": contract_drift_count,
        "p95_regression_ratio": f"{p95_regression_ratio:.4f}",
        "chain_head_hash": latest.event_hash,
        "chain_verified": chain_ok,
        "issued_at_utc": issued_at,
    }
    signature = _unsigned_payload_hash(unsigned)
    signed_payload = {**unsigned, "certificate_sha256": signature}
    cert = ParityCertificate(**signed_payload)
    md_text = _render_markdown_pt_br(cert, root_causes, len(history))
    return cert, signed_payload, md_text


def write_certificate_bundle(
    output_dir: Path | str,
    certificate: ParityCertificate,
    signed_payload: Mapping[str, Any],
    markdown_text: str,
    *,
    shield: ClientPathShield | None = None,
) -> tuple[Path, Path]:
    """Persist JSON and PT-BR Markdown certificates safely via ClientPathShield."""
    active_shield = shield or ClientPathShield()
    safe_dir = active_shield.validate_write(output_dir)
    safe_dir.mkdir(parents=True, exist_ok=True)

    json_path = active_shield.validate_write(
        safe_dir / f"{certificate.migration_id}_certificate.json"
    )
    md_path = active_shield.validate_write(safe_dir / f"{certificate.migration_id}_certificate.md")

    json_bytes = (json.dumps(dict(signed_payload), indent=2, sort_keys=True) + "\n").encode("utf-8")
    json_path.write_bytes(json_bytes)
    md_path.write_bytes(markdown_text.encode("utf-8"))
    return json_path, md_path


def certificate_to_dict(certificate: ParityCertificate) -> dict[str, Any]:
    """Serialize ParityCertificate to plain dictionary."""
    return asdict(certificate)
