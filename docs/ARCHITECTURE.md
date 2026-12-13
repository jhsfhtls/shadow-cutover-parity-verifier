# Architecture — shadow-cutover-parity-verifier

```mermaid
flowchart TD
    WL["Synthetic / Recorded Workload<br/>SQL + HTTP REST (seed=42)"] --> GUARD{"SideEffectGuard<br/>read_only=True / MockMutationSink"}
    GUARD --> LEG["LegacyTarget (SQL / API v1)"]
    GUARD --> CAND["CandidateTarget (SQL / API v2)"]
    LEG --> CANON["Canonicalizer<br/>DECIMAL(18,4) + Manaus/SP/UTC"]
    CAND --> CANON
    CANON --> DIFF["StreamingDiffEngine (DuckDB Hash-Buckets)"]
    DIFF --> DIAG["DiffRootCauseClassifier (6 FDE Categories)"]
    DIAG --> GATE{"CanaryCutoverController<br/>SQLite WAL SHA-256 Hash-Chain"}
    GATE -- "Critical Mismatch or P95 Breach" --> RB["AUTO_ROLLBACK_TO_LEGACY (< 50ms)"]
    GATE -- "100% Parity" --> PROM["Promote 0->5->25->50->100% + SHA-256 Cert"]
    PROM --> SDK["ShadowCutoverVerifier + ClientPathShield"]
    RB --> SDK
    SDK --> IFACES["SDK | CLI scp | FastAPI 127.0.0.1:8090 | scp-mcp"]
```

## Module Responsibilities
- `shield/`: `ClientPathShield` (`POP_T_154` / `POP_T_009`) and `SideEffectGuard` / `MockMutationSink`.
- `replay/`: `workload.py` (`seed=42`), `Canonicalizer` (`DECIMAL(18,4)`, timezones), `SQLTarget`, `HTTPTarget`, and `ShadowReplayEngine`.
- `diff/`: `StreamingDiffEngine` (DuckDB `READ_ONLY` hash-bucket drill-down) and `DiffRootCauseClassifier` (6 FDE root-cause categories).
- `cutover/`: `CanaryCutoverController` (SQLite WAL `SHA-256` hash-chain, `< 50ms` auto-rollback) and `ParityCertificate` (signed JSON + PT-BR Markdown).
- `evals/`: `ParityEvalSuite` (`USD 0.00` deterministic suite) and C.O.R.E. skill eval contract exporter.
- `sdk.py`, `cli.py`, `api/app.py`, `mcp/server.py`: 4-interface parity facade (`SDK == CLI == REST == MCP`).
