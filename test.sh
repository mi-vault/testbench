#!/usr/bin/env bash
# TestBench one-command test suite (Linux/macOS). Mirror of test.ps1.
set -euo pipefail
cd "$(dirname "$0")"
PYTHONPATH=src python3 -m unittest discover -s tests -v "$@"
