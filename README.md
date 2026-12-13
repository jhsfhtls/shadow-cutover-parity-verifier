# shadow-cutover-parity-verifier

> **Stateless Strangler Fig & Zero-Downtime Cutover Verifier:** Streaming DuckDB Hash-Bucket `DECIMAL(18,4)` Diffing (`100k+` rows `< 5s`), REST Shadow Replay, 6-Category Root-Cause Diagnostics, and `SHA-256` Hash-Chained Canary Rollback (`< 50ms`) (`Python`, `DuckDB`, `SQLite WAL`, `FastAPI`, `MCP`).

---

## 1. Key Guarantees

- **Zero Shadow Mutations (`SideEffectGuard`):** Analytical queries execute strictly with `read_only=True`, while replayed `POST`/`PUT`/`PATCH`/`DELETE` HTTP calls are intercepted by a `MockMutationSink` (`dry_run=True`) so shadow verification never mutates downstream systems.
- **High-Throughput Financial Parity:** Streaming DuckDB hash-bucket diffing compares `100,000+` rows across multi-timezone cutoffs in under `5s` with exact `DECIMAL(18,4)` accounting and REST contract parity checks.
- **Automated FDE Root-Cause Taxonomy:** Classifies divergences automatically across 6 root-cause categories to eliminate manual side-by-side log inspection.
- **Fail-Closed Canary Cutover (`< 50ms` Rollback):** Backed by a `SHA-256` hash-chained state machine that triggers `AUTO_ROLLBACK_TO_LEGACY` within `< 50ms` on any critical financial mismatch or `P95` latency regression.

---

## 2. Architecture

```mermaid
flowchart TD
    LEG["Legacy SQL / API Source"] --> GUARD["SideEffectGuard (Read-Only SQL + MockMutationSink)"]
    CAND["Candidate SQL / API Target"] --> GUARD
    GUARD --> DIFF["Streaming DuckDB Hash-Bucket Diff (DECIMAL 18,4)"]
    GUARD --> API["REST Contract Shadow Replay"]
    DIFF --> DIAG["6-Category Root-Cause Classifier"]
    API --> DIAG
    DIAG --> CAN["Canary State Machine (SHA-256 Audit Chain)"]
    CAN -- "Critical Drift / P95 Spike" --> RB["AUTO_ROLLBACK_TO_LEGACY (< 50ms)"]
    CAN -- "100% Parity" --> CERT["Cutover Certification (SDK | CLI | FastAPI | MCP)"]
```

---

## 3. Quickstart & Verification Gates

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe scripts\generate_cutover_workload.py --seed 42 --rows 100000
.\.venv\Scripts\pytest.exe --cov=scp_verifier -v
```

### 4-Interface Parity (`SDK == CLI == FastAPI == MCP`)

- **Python SDK (`ShadowCutoverVerifier`):**
  ```python
  from scp_verifier import ShadowCutoverVerifier

  svc = ShadowCutoverVerifier()
  diff = svc.diff_sql(
      "~/.scp-verifier/workloads/seed_42/legacy.duckdb",
      "~/.scp-verifier/workloads/seed_42/candidate_clean.duckdb",
  )
  ```
- **CLI (`scp`):**
  ```bash
  scp diff-sql ~/.scp-verifier/workloads/seed_42/legacy.duckdb ~/.scp-verifier/workloads/seed_42/candidate_clean.duckdb
  scp replay-api ~/.scp-verifier/workloads/seed_42/api_workload.jsonl --variant clean
  scp diagnose ~/.scp-verifier/workloads/seed_42/legacy.duckdb ~/.scp-verifier/workloads/seed_42/candidate_buggy.duckdb
  scp certify mig-001 --rows 100000 --api-requests 100
  scp eval
  ```
- **FastAPI REST (`127.0.0.1:8090`):**
  ```bash
  python -c "from scp_verifier.api import serve; serve()"
  ```
- **Read-Only MCP Server (`scp-mcp` stdio):** Exposes `scp_diff_sql`, `scp_diagnose`, `scp_cutover_status`, and `scp_eval` over JSON-RPC 2.0 wrapped in `<untrusted_data>`.

---

## 4. Repository Map

| Path | Purpose |
| :--- | :--- |
| [`docs/`](docs/) | System architecture and ADRs covering `SideEffectGuard`, hash-bucket diffing, root-cause taxonomy, and canary state machines |
| [`catalog/`](catalog/) | Declarative `cutover_gates.yaml` and `parity_policies.yaml` thresholds |
| [`src/scp_verifier/`](src/scp_verifier/) | Core diff/replay/diagnostic engines, SDK, CLI, FastAPI server, and `scp-mcp` |
| [`scripts/`](scripts/) & [`tests/`](tests/) | Environment bootstrap scripts, `100k+`-row workload generator, and `pytest` verification suite |

---

## 5. Stateless Design & Security

- Zero secrets, `.env` files, or production datasets are stored in Git; all generated workloads and cutover certificates stay isolated inside `~/.scp-verifier/`.
- Read-only enforcement on legacy/candidate databases and `dry_run=True` sinks guarantee safe verification prior to production cutover.
