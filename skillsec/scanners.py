"""Open-source scanners: Cisco skill-scanner and NVIDIA SkillSpector (run as local CLIs)."""
from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from . import config

SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
TIMEOUT_S = 600


def _sort(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: -SEV_ORDER.get(f.get("severity") or "", -1))


def _rel(path: str | None, root: Path) -> str | None:
    if not path:
        return path
    try:
        return str(Path(path).resolve().relative_to(root.resolve()))
    except ValueError:
        return Path(path).name


_NOISE = ("LiteLLM:WARNING", "model cost map", "model_prices_and_context", "Falling back to local backup",
          "Give Feedback / Get Help", "litellm.turn_on_debug", "LiteLLM.Info")


def error_summary(*texts: str, limit: int = 700) -> str:
    """Pull the lines that explain a failure, skipping LiteLLM warning noise."""
    lines = [ln.strip() for t in texts for ln in (t or "").splitlines() if ln.strip()]
    lines = [ln for ln in lines if not any(n in ln for n in _NOISE)]
    key = [ln for ln in lines if any(w in ln.lower() for w in ("error", "failed", "exception", "denied", "invalid", "required"))]
    text = "\n".join(dict.fromkeys(key or lines[-6:]))
    return text[-limit:] or "no output"


def llm_failure(raw_text: str) -> str | None:
    """Return a short reason if the LLM judge failed but the scanner still produced rules-only results."""
    for ln in raw_text.splitlines():
        if "LLM analysis failed" in ln or "LLM API error" in ln:
            reason = ln.split(":", 1)[-1].strip().strip('",')
            return reason[:300] or "LLM analysis failed"
    return None


def version(bin_path: Path | None) -> str:
    if not bin_path:
        return ""
    try:
        out = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, timeout=60,
                             env=config.scanner_env()).stdout.strip()
        return out.split()[-1].lstrip("vV") if out else "?"
    except Exception:  # noqa: BLE001
        return "?"


def run_cisco(skill_dir: Path, raw_dir: Path, behavioral: bool = True, use_llm: bool = False) -> dict:
    exe = config.cisco_bin()
    if not exe:
        return {"status": "not_run", "note": "Cisco skill-scanner not installed (run ./setup.sh)"}
    raw = raw_dir / f"cisco_{skill_dir.name}.json"
    cmd = [str(exe), "scan", str(skill_dir), "--format", "json", "--output", str(raw)]
    mode = ["static"]
    if behavioral:
        cmd.append("--use-behavioral"); mode.append("behavioral dataflow")
    if use_llm:
        cmd.append("--use-llm"); mode.append(f"LLM judge: {config.cisco_llm_model()}")
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S, env=config.scanner_env())
    except subprocess.TimeoutExpired:
        return {"status": "error", "note": f"timed out after {TIMEOUT_S}s"}
    elapsed = round(time.time() - t0, 1)
    (raw_dir / f"cisco_{skill_dir.name}.log").write_text((p.stdout or "") + "\n--- stderr ---\n" + (p.stderr or ""))
    try:
        data = json.loads(raw.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {"status": "error", "note": error_summary(p.stderr, p.stdout), "seconds": elapsed}
    failed = [a for a in (data.get("analyzers_failed") or []) if isinstance(a, dict)]
    llm_err = next((str(a.get("error") or "LLM analysis failed") for a in failed if "llm" in str(a.get("analyzer", "")).lower()), None)
    if use_llm and not llm_err:
        llm_err = llm_failure(raw.read_text() + "\n" + (p.stderr or ""))
    other_failed = [f'{a.get("analyzer")}: {str(a.get("error"))[:150]}' for a in failed if "llm" not in str(a.get("analyzer", "")).lower()]
    findings = [{
        "severity": (f.get("severity") or "").upper(),
        "rule": f.get("rule_id"),
        "title": f.get("title"),
        "category": f.get("category"),
        "file": _rel(f.get("file_path"), skill_dir),
        "line": f.get("line_number"),
        "detail": f.get("description"),
    } for f in data.get("findings", []) if not str(f.get("rule_id", "")).endswith("ANALYSIS_FAILED")]
    safe = bool(data.get("is_safe"))
    out = {"status": "done", "verdict": "pass" if safe else "flag", "label": "Safe" if safe else "Unsafe",
           "score": data.get("max_severity"), "mode": " + ".join(mode), "seconds": elapsed,
           "findings": _sort(findings)}
    if llm_err:
        out["mode"] = out["mode"].replace("LLM judge", "LLM judge FAILED")
        out["note"] = f"⚠️ LLM judge failed, so these are rules-only results: {llm_err[:400]}"
    if other_failed:
        out["note"] = ((out.get("note") or "") + "\n⚠️ Analyzer errors: " + "; ".join(other_failed)).strip()
    return out


def run_nvidia(skill_dir: Path, raw_dir: Path, use_llm: bool = False) -> dict:
    exe = config.nvidia_bin()
    if not exe:
        return {"status": "not_run", "note": "SkillSpector not installed (run ./setup.sh)"}
    raw = raw_dir / f"nvidia_{skill_dir.name}.json"
    cmd = [str(exe), "scan", str(skill_dir), "--format", "json", "--output", str(raw)]
    if not use_llm:
        cmd.insert(3, "--no-llm")
    mode = "static + AST + taint" + (f" + LLM semantic: {config.nvidia_llm_model()}" if use_llm else "")
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_S, env=config.scanner_env())
    except subprocess.TimeoutExpired:
        return {"status": "error", "note": f"timed out after {TIMEOUT_S}s"}
    elapsed = round(time.time() - t0, 1)
    try:
        data = json.loads(raw.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {"status": "error", "note": error_summary(p.stderr, p.stdout), "seconds": elapsed}
    ra = data.get("risk_assessment", {})
    rec = (ra.get("recommendation") or "").upper()
    findings = [{
        "severity": (i.get("severity") or "").upper(),
        "rule": i.get("id"),
        "title": i.get("pattern"),
        "category": i.get("category"),
        "file": (i.get("location") or {}).get("file"),
        "line": (i.get("location") or {}).get("start_line"),
        "detail": i.get("explanation"),
    } for i in data.get("issues", [])]
    flagged = rec not in ("", "SAFE", "SAFE_TO_INSTALL", "INSTALL")
    note = None
    if use_llm and not (data.get("metadata") or {}).get("llm_available", True):
        note = "⚠️ LLM analysis was requested but unavailable, so these are rules-only results: " + error_summary(p.stderr, p.stdout, limit=300)
        mode = mode.replace("LLM semantic", "LLM semantic FAILED")
    return {"status": "done", "verdict": "flag" if flagged else "pass", "note": note,
            "label": rec.replace("_", " ").title() if rec else "-",
            "score": f'{ra.get("score", "?")}/100 · {ra.get("severity", "")}', "mode": mode,
            "seconds": elapsed, "findings": _sort(findings)}
