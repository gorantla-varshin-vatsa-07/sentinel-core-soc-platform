#!/usr/bin/env bash
# Linux/macOS convenience wrapper; the real launcher is cross-platform Python.
cd "$(dirname "$0")/.." && exec python3 scripts/socshield.py "${@:-run}"
