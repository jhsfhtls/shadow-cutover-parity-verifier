# ADR-005: Stateless IP Shield (POP_T_154) and 4-Interface Parity

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
This open-core verifier must never store client dumps, `.env` secrets, or internal IP inside the public repository while serving consistent behavior across automation surfaces.

## Decision
1. Enforce `ClientPathShield` to block secret paths (`.env*`, `*.key`, `*.pem`) and forbid writing client or runtime artifacts inside the public repository tree; isolate local state under `~/.scp-verifier/`.
2. Expose all operations through the canonical `ShadowCutoverVerifier` SDK facade with bit-identical parity across CLI (`scp`), FastAPI (`127.0.0.1:8090`), and read-only MCP (`scp-mcp` with `<untrusted_data>` wrapping).

## Consequences
Safe open-core distribution with zero credential or client-data leakage risk.
