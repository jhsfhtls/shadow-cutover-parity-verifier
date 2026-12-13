# ADR-004: Canary Cutover State Machine and Sub-50ms Auto-Rollback

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
Zero-downtime Strangler Fig migrations (`POP_T_020`) require progressive traffic shifting with an auditable, tamper-evident trail and instant fail-closed rollback.

## Decision
Persist stage transitions (`SHADOW_0_PCT -> CANARY_5_PCT -> CANARY_25_PCT -> CANARY_50_PCT -> CUTOVER_100_PCT`) in SQLite WAL with a `SHA-256` hash-chain (`~/.scp-verifier/cutover_state.db`). Any critical financial mismatch (`>= 1`) or `P95` SLA breach transitions atomically to `AUTO_ROLLBACK_TO_LEGACY` in `< 50ms` and invalidates promotion until parity is restored.

## Consequences
Cutover decisions are offline-verifiable via SHA-256 Parity Certificates and strictly fail-closed.
