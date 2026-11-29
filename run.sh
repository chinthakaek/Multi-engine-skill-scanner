#!/usr/bin/env bash
cd "$(dirname "$0")"
[ -x .venv/bin/streamlit ] || { echo "Run ./setup.sh first"; exit 1; }
exec .venv/bin/streamlit run app.py "$@"
