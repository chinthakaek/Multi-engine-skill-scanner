#!/usr/bin/env bash
# One-time setup: app venv + one isolated venv per open-source scanner. Safe to re-run.
set -euo pipefail
cd "$(dirname "$0")"
PYVER="${PYVER:-3.13}"
PY="$(command -v "python$PYVER" || command -v python3)"

mkvenv() {  # mkvenv <dir> <pip args...>
  local dir="$1"; shift
  if command -v uv >/dev/null; then
    [ -x "$dir/bin/python" ] || uv venv --python "$PYVER" "$dir" -q
    uv pip install -q --python "$dir/bin/python" "$@" && return 0
    echo "   uv install failed; falling back to pip"
  else
    [ -x "$dir/bin/python" ] || "$PY" -m venv "$dir"
  fi
  "$dir/bin/python" -m pip --version >/dev/null 2>&1 || "$dir/bin/python" -m ensurepip >/dev/null
  "$dir/bin/python" -m pip install -q --disable-pip-version-check "$@"
}


# Trust the macOS keychain (incl. corporate TLS-decryption CAs) in every venv, via a startup hook.
add_truststore_hook() {  # add_truststore_hook <venv>
  local dir="$1" sp
  sp="$("$dir/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
  "$dir/bin/python" -m pip --version >/dev/null 2>&1 || true
  cat > "$sp/skillsec_truststore.py" <<'PY'
try:  # use the OS trust store (macOS keychain) so corporate SSL decryption works
    import truststore
    truststore.inject_into_ssl()
except Exception:
    pass
PY
  echo "import skillsec_truststore" > "$sp/skillsec_truststore.pth"
}

echo "→ App environment (.venv)"
mkvenv .venv -r requirements.txt
echo "→ Cisco skill-scanner (.venv-cisco)"
mkvenv .venv-cisco cisco-ai-skill-scanner truststore
echo "→ NVIDIA SkillSpector (.venv-nvidia)"
mkvenv .venv-nvidia skillspector truststore || mkvenv .venv-nvidia "git+https://github.com/NVIDIA/skillspector.git" truststore

for v in .venv .venv-cisco .venv-nvidia; do add_truststore_hook "$v"; done

[ -f .env ] || echo "→ No .env yet: copy .env.example to .env and add your AIRS credentials."
echo
.venv-cisco/bin/skill-scanner --version || true
.venv-nvidia/bin/skillspector --version || true
echo "Done. Start the app with ./run.sh"
