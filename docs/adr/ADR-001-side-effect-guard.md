# ADR-001: SideEffectGuard and Anti-Mutation Isolation in Shadow Mode

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
Dual-run shadow traffic against a candidate system risks duplicate charges, ledger writes, or external webhook mutations if write operations leak out of shadow mode.

## Decision
1. SQL shadow connections MUST use `read_only=True` and pass query validation in `SideEffectGuard.validate_sql`, which permits only `SELECT` / `WITH ... SELECT` and blocks multi-statement or DDL/DML keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `TRUNCATE`, `COPY`, `ATTACH`, etc.).
2. HTTP mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) in shadow mode MUST set `dry_run=True` and route to `MockMutationSink` without hitting external networks. Any non-dry-run mutating attempt raises `ShadowMutationSafetyError` immediately (fail-closed).

## Consequences
Shadow replay is provably side-effect free while capturing deterministic SHA-256 mutation intent digests for parity inspection.
