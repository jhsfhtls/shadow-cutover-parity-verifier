"""Generate deterministic synthetic SQL and REST workloads (seed=42)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from scp_verifier.replay.workload import generate_dual_workload, manifest_to_dict


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic shadow cutover dual workload (SQL + REST)."
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed.")
    parser.add_argument("--rows", type=int, default=100_000, help="Number of SQL ledger rows.")
    parser.add_argument(
        "--api-requests", type=int, default=100, help="Number of REST workload requests."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Target directory (defaults to ~/.scp-verifier/workloads/seed_<seed>).",
    )
    args = parser.parse_args()

    manifest = generate_dual_workload(
        seed=args.seed,
        num_rows=args.rows,
        num_api_requests=args.api_requests,
        output_dir=args.output_dir,
    )
    print(json.dumps(manifest_to_dict(manifest), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
