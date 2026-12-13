"""Streaming DuckDB hash-bucket diff engine and 6-category root-cause classifier."""

from __future__ import annotations

from scp_verifier.diff.classifier import (
    DiffRootCauseClassifier,
    DiscrepancyRecord,
    RootCauseCategory,
    Severity,
)
from scp_verifier.diff.streaming import (
    BucketSummary,
    StreamingDiffEngine,
    StreamingDiffReport,
)

__all__ = [
    "BucketSummary",
    "DiffRootCauseClassifier",
    "DiscrepancyRecord",
    "RootCauseCategory",
    "Severity",
    "StreamingDiffEngine",
    "StreamingDiffReport",
]
