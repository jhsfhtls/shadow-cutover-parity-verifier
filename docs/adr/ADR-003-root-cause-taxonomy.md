# ADR-003: Deterministic Root-Cause Taxonomy (6 FDE Categories)

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
Raw row diffs slow down Forward Deployed Engineers during cutover war rooms because symptoms (e.g., cent drift, date shifts, duplicated rows) require manual triage.

## Decision
Classify every detected discrepancy deterministically into six actionable categories:
1. `FLOAT_IEEE754_DRIFT`
2. `TIMEZONE_BOUNDARY_SHIFT`
3. `MISSING_JOIN_CARDINALITY_FANOUT`
4. `NULL_VS_EMPTY_SEMANTIC_DRIFT`
5. `STATUS_ENUM_MAPPING_GAP`
6. `LATENCY_P95_REGRESSION`

## Consequences
Every cutover gate failure emits an immediately actionable engineering diagnosis without LLM heuristics.
