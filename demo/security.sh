#!/usr/bin/env bash
# The vault's security checks, in the order of Trail of Bits' guidance: static analysis, then property testing.
#
#   ./security.sh            Slither, forge lint, the unit, fuzz and invariant tests, and the veto monitor's tests
#   ./security.sh --deep     the same with 10x the fuzz and invariant runs
#
# Slither is installed into demo/.tools on first use (no change to the system Python).
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$PWD/.tools/bin:$HOME/.foundry/bin:$PATH" PYTHONPATH="$PWD/.tools${PYTHONPATH:+:$PYTHONPATH}"

if ! command -v slither >/dev/null; then
    python3 -m pip install --quiet --target .tools slither-analyzer
fi

echo "== Slither (static analysis; the configuration is slither.config.json)"
slither . --config-file slither.config.json || true     # findings are reviewed in SECURITY.md, not fatal

echo "== forge lint"
forge lint src

if [[ "${1:-}" == "--deep" ]]; then
    export FOUNDRY_PROFILE=deep
fi
echo "== forge test (unit, fuzz, invariant; profile ${FOUNDRY_PROFILE:-default})"
forge test

echo "== the veto monitor's tests (anvil on port 8548)"
python3 test_monitor.py
