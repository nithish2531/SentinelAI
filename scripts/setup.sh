#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
fi
.venv/bin/python -m pip install -r requirements.txt
if [ ! -e .env ]; then cp .env.example .env; chmod 600 .env; fi
printf '%s\n' 'Setup complete. Demo: .venv/bin/python main.py --demo' 'Live: edit .env, configure infrastructure, then .venv/bin/python main.py'
