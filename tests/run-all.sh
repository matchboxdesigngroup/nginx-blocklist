#!/usr/bin/env bash
# Run the whole suite: unit tests first (fast, no nginx), then the two
# integration suites, which drive a private unprivileged nginx.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

printf '\033[1m=== Unit tests ===\033[0m\n'
python3 "$ROOT/tests/test_unit.py" 2>&1 | tail -5
unit=${PIPESTATUS[0]}

printf '\n\033[1m=== Integration tests ===\033[0m\n'
"$ROOT/tests/integration.sh"
integration=$?

printf '\n\033[1m=== Wazuh active-response tests ===\033[0m\n'
"$ROOT/tests/test_wazuh_ar.sh"
wazuh=$?

printf '\n\033[1m=== Result ===\033[0m\n'
[ "$unit" -eq 0 ] && echo "unit:        pass" || echo "unit:        FAIL"
[ "$integration" -eq 0 ] && echo "integration: pass" || echo "integration: FAIL"
[ "$wazuh" -eq 0 ] && echo "wazuh:       pass" || echo "wazuh:       FAIL"
[ "$unit" -eq 0 ] && [ "$integration" -eq 0 ] && [ "$wazuh" -eq 0 ]
