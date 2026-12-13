"""Shadow replay, canonicalization, and deterministic synthetic workload utilities."""

from __future__ import annotations

from scp_verifier.replay.canonicalizer import Canonicalizer, ParityPolicy
from scp_verifier.replay.engine import (
    APIReplayBatchSummary,
    APIReplayItemResult,
    ShadowReplayEngine,
    SQLReplayPairResult,
    TelemetrySpan,
    compute_p95_ms,
)
from scp_verifier.replay.targets import (
    HTTPExecutionResult,
    HTTPTarget,
    SQLExecutionResult,
    SQLTarget,
)
from scp_verifier.replay.workload import WorkloadManifest, generate_dual_workload

__all__ = [
    "APIReplayBatchSummary",
    "APIReplayItemResult",
    "Canonicalizer",
    "HTTPExecutionResult",
    "HTTPTarget",
    "ParityPolicy",
    "SQLExecutionResult",
    "SQLReplayPairResult",
    "SQLTarget",
    "ShadowReplayEngine",
    "TelemetrySpan",
    "WorkloadManifest",
    "compute_p95_ms",
    "generate_dual_workload",
]
