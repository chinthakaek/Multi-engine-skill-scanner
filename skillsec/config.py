"""App configuration: paths, limits and secrets loaded from ./.env (never displayed)."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

try:  # trust the OS certificate store (macOS keychain), so corporate TLS decryption works for AIRS API calls
    import truststore
    truststore.inject_into_ssl()
except Exception:  # noqa: BLE001
    pass

try:
    from dotenv import load_dotenv
except ImportError:  # minimal fallback: KEY=VALUE lines, optional quotes/export, no overrides
    def load_dotenv(path, override=False):
        p = Path(path)
        if not p.is_file():
            return False
        for line in p.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.removeprefix("export ").partition("=")
            key, val = key.strip(), val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                val = val[1:-1]
            if key and (override or key not in os.environ):
                os.environ[key] = val
        return True

APP_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = APP_DIR / ".env"
load_dotenv(ENV_FILE, override=False)

RUNS_DIR = APP_DIR / "runs"
SAMPLES_DIR = APP_DIR / "samples"

# Upload limits (mirror Prisma AIRS packaging limits)
MAX_UPLOAD_MB = 100
MAX_UNZIPPED_MB = 500
MAX_FILES_PER_UPLOAD = 5000
MAX_SKILLS_PER_RUN = 100

# Environment variables that must never be passed to the open-source scanner subprocesses
SECRET_PREFIXES = ("MODEL_SECURITY_", "AIRS_")


def _find_bin(env_var: str, venv_rel: str, exe: str) -> Path | None:
    candidates = [os.getenv(env_var), str(APP_DIR / venv_rel), shutil.which(exe)]
    for c in candidates:
        if c and Path(c).expanduser().is_file():
            return Path(c).expanduser()
    return None


def cisco_bin() -> Path | None:
    return _find_bin("CISCO_SKILL_SCANNER_BIN", ".venv-cisco/bin/skill-scanner", "skill-scanner")


def nvidia_bin() -> Path | None:
    return _find_bin("SKILLSPECTOR_BIN", ".venv-nvidia/bin/skillspector", "skillspector")


def airs_missing() -> list[str]:
    """Names of required AIRS settings that are not set (values are never read out)."""
    missing = []
    if not os.getenv("AIRS_SCSG_UUID"):
        missing.append("AIRS_SCSG_UUID")
    if not os.getenv("MODEL_SECURITY_ACCESS_TOKEN"):
        for k in ("MODEL_SECURITY_CLIENT_ID", "MODEL_SECURITY_CLIENT_SECRET"):
            if not os.getenv(k):
                missing.append(k)
    return missing


def scanner_env() -> dict[str, str]:
    """Environment for scanner subprocesses with AIRS secrets removed."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(SECRET_PREFIXES)}
    # LiteLLM (used by Cisco's LLM judge) otherwise fetches a price list from GitHub on every run and
    # prints warnings/banners to stdout, which breaks JSON parsing behind TLS decryption.
    env.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    env.setdefault("LITELLM_LOG", "ERROR")
    return env


SKILLSPECTOR_PROVIDER_KEYS = {
    "openai": ["OPENAI_API_KEY"], "anthropic": ["ANTHROPIC_API_KEY"],
    "azure_openai": ["AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT"],
    "openai_compatible": ["SKILLSPECTOR_COMPAT_API_KEY", "SKILLSPECTOR_COMPAT_BASE_URL"],
    "claude_cli": [], "gemini_cli": [], "opencode_cli": [],
}


CISCO_KEYLESS_PREFIXES = ("bedrock/", "bedrock-mantle/", "vertex_ai/", "ollama/", "apple-fm/")


def cisco_llm_missing() -> list[str]:
    """Bedrock, Vertex AI, Ollama and Apple FM use their own credentials, so no API key is needed for them."""
    model = os.getenv("SKILL_SCANNER_LLM_MODEL", "anthropic/claude-sonnet-5-5").lower()
    if model.startswith(CISCO_KEYLESS_PREFIXES) or os.getenv("SKILL_SCANNER_LLM_API_KEY"):
        return []
    return ["SKILL_SCANNER_LLM_API_KEY"]


def cisco_llm_model() -> str:
    return os.getenv("SKILL_SCANNER_LLM_MODEL", "anthropic/claude-sonnet-5-5 (default)")


def nvidia_llm_model() -> str:
    provider = os.getenv("SKILLSPECTOR_PROVIDER", "?")
    return f"{provider}/{os.getenv('SKILLSPECTOR_MODEL', 'provider default')}"


def nvidia_llm_missing() -> list[str]:
    provider = os.getenv("SKILLSPECTOR_PROVIDER", "").strip().lower()
    if not provider:
        return ["SKILLSPECTOR_PROVIDER"]
    needed = SKILLSPECTOR_PROVIDER_KEYS.get(provider)
    if needed is None:  # other providers: let SkillSpector validate
        return []
    return [k for k in needed if not os.getenv(k)]


def dir_size(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file()) if path.exists() else 0
