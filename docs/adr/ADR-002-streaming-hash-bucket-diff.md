# ADR-002: Streaming Hash-Bucket Diff in DuckDB and DECIMAL(18,4) Parity

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
Loading 100,000+ legacy vs. candidate records into Python dictionaries causes memory spikes, while IEEE-754 `float` coercion hides `R$ 0.01` rounding errors.

## Decision
1. Monetary fields are strictly represented and compared as `DECIMAL(18,4)` (`ROUND_HALF_EVEN`), never binary `float`.
2. Large-scale SQL comparisons partition primary keys into `B` deterministic hash-buckets in DuckDB, compare bucket-level aggregates first, and drill down to row/column level only inside divergent buckets (`O(divergences)` working memory).

## Consequences
Sub-5s parity verification on 100k+ rows with exact cent-level precision and bounded memory footprint.
