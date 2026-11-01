#!/bin/bash
# One command, whole proof: case table, tests, mutants. Exit 0 only if all three pass.
set -uo pipefail
cd "$(dirname "$0")"
python3 evaluate.py || exit 1
echo
python3 -m pytest -q -p no:cacheprovider || exit 1
echo
python3 mutants.py
