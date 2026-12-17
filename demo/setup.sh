#!/usr/bin/env bash
# Prepares the demo: pycryptodome in demo/.deps (no change to the system Python), then the contracts.
# Needs python3 with pip, and Foundry (forge and anvil, on PATH or in ~/.foundry/bin).
set -euo pipefail
cd "$(dirname "$0")"
python3 -m pip install --quiet --target .deps pycryptodome
FORGE=$(command -v forge || echo "$HOME/.foundry/bin/forge")
"$FORGE" build
echo "ready: python3 walkthrough.py   (or: forge test -vv)"
