#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
python3 layers.py cases/l7_fail_bypass_noauth_nolimit/manifest.json cases/l7_fail_bypass_noauth_nolimit/evidence --json "${TMPDIR:-/tmp}/sl.json"
