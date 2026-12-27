#!/usr/bin/env bash
# Usage: ./run_all.sh "/path/to/protected.exe"
set -euo pipefail
cd "$(dirname "$0")"

TARGET="${1:-${ENIGMA_TARGET:-}}"
if [[ -z "$TARGET" ]]; then
  echo 'Usage: ./run_all.sh "/path/to/protected.exe"'
  exit 2
fi

python scripts/env_check.py "$TARGET"
python scripts/s1_identify.py "$TARGET"
python scripts/auto_unpack.py "$TARGET"
python scripts/verify_output.py "$TARGET"
python scripts/emulate_verify.py "$TARGET"

echo
echo "ALL STEPS PASSED."
