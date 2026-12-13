#!/usr/bin/env bash
set -euo pipefail

SEED="${SCP_SEED:-42}"
ROWS="${SCP_ROWS:-100000}"
SKIP_WORKLOAD="${1:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_DIR="${REPO_ROOT}/.venv"
STATE_DIR="${HOME}/.scp-verifier"

if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
  python3 -m venv "${VENV_DIR}"
fi

"${VENV_DIR}/bin/python" -m pip install --upgrade pip
"${VENV_DIR}/bin/python" -m pip install -e "${REPO_ROOT}[dev]"

mkdir -p "${STATE_DIR}"

if [[ "${SKIP_WORKLOAD}" != "--skip-workload" ]]; then
  "${VENV_DIR}/bin/python" "${REPO_ROOT}/scripts/generate_cutover_workload.py" --seed "${SEED}" --rows "${ROWS}"
fi

echo "[OK] shadow-cutover-parity-verifier bootstrapped in ${VENV_DIR} (state: ${STATE_DIR})"
