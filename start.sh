#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -x ".venv/bin/python" ]; then
  echo "[start] .venv not found or not executable. Please install dependencies first."
  exit 1
fi

".venv/bin/python" webui.py --host 127.0.0.1 --port 9002
