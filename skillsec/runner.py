"""Run orchestration: stage skills, run the selected scanners, persist results per run."""
from __future__ import annotations

import datetime as dt
import json
import secrets
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import airs, config, ingest, scanners

Progress = Callable[[str], None]


@dataclass
class Options:
    cisco: bool = True
    nvidia: bool = True
    airs: bool = True
    cisco_behavioral: bool = True
    cisco_llm: bool = False
    nvidia_llm: bool = False
    keep_files: bool = True
    airs_timeout: int = 600
    airs_wait_dynamic: bool = False
    labels: dict = field(default_factory=dict)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def new_run_dir() -> Path:
    rid = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)
    d = config.RUNS_DIR / rid
    (d / "raw").mkdir(parents=True)
    return d


def save(run_dir: Path, results: dict) -> None:
    results["updated_at"] = now()
    (run_dir / "results.json").write_text(json.dumps(results, indent=2))


def load(run_dir: Path) -> dict:
    return json.loads((run_dir / "results.json").read_text())


def list_runs() -> list[Path]:
    if not config.RUNS_DIR.exists():
        return []
    return sorted((d for d in config.RUNS_DIR.iterdir() if (d / "results.json").exists()), reverse=True)


def run(run_dir: Path, uploads: list[tuple[str, bytes]], samples: list[str], opts: Options,
        progress: Progress = lambda m: None) -> dict:
    progress("Staging skills…")
    staged = ingest.stage_skills(run_dir, uploads, samples)
    results = {
        "run_id": run_dir.name, "created_at": now(),
        "options": {k: v for k, v in opts.__dict__.items() if k != "labels"},
        "scanners": {
            "cisco": {"name": "Cisco skill-scanner", "version": scanners.version(config.cisco_bin()) if opts.cisco else ""},
            "nvidia": {"name": "NVIDIA SkillSpector", "version": scanners.version(config.nvidia_bin()) if opts.nvidia else ""},
            "airs": {"name": "Prisma AIRS AI Skill Security", "version": "SaaS"},
        },
        "skills": {},
    }
    for name, s in staged.items():
        p = Path(s["path"])
        results["skills"][name] = {"meta": s["meta"], "path": s["path"], "files": ingest.list_files(p)}
    save(run_dir, results)
    raw = run_dir / "raw"

    # 1) Submit to AIRS first so it analyses while the local scanners run
    client, submitted = None, {}
    if opts.airs:
        missing = config.airs_missing()
        if missing:
            for name in staged:
                results["skills"][name]["airs"] = {"status": "not_run", "note": f"Missing in .env: {', '.join(missing)}"}
        else:
            try:
                progress("Prisma AIRS: authenticating…")
                client = airs.AirsClient()
            except Exception as e:  # noqa: BLE001
                for name in staged:
                    results["skills"][name]["airs"] = {"status": "error", "note": str(e)[:400]}
            if client:
                for name, s in staged.items():
                    try:
                        progress(f"Prisma AIRS: submitting {name}")
                        submitted[name] = client.submit(Path(s["path"]), name)
                    except Exception as e:  # noqa: BLE001
                        results["skills"][name]["airs"] = {"status": "error", "note": str(e)[:400]}

    # 2) Local open-source scanners in parallel
    jobs = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for name, s in staged.items():
            p = Path(s["path"])
            if opts.cisco:
                jobs.append(pool.submit(lambda n=name, p=p: (n, "cisco", scanners.run_cisco(p, raw, opts.cisco_behavioral, opts.cisco_llm))))
            if opts.nvidia:
                jobs.append(pool.submit(lambda n=name, p=p: (n, "nvidia", scanners.run_nvidia(p, raw, opts.nvidia_llm))))
        for i, fut in enumerate(as_completed(jobs), 1):
            n, key, res = fut.result()
            results["skills"][n][key] = res
            progress(f"Open-source scanners: {i}/{len(jobs)} done ({key} → {n}: {res.get('label', res.get('status'))})")
    save(run_dir, results)

    # 3) Collect AIRS verdicts
    for name, sub in submitted.items():
        try:
            scan = sub["scan"]
            st = (scan.get("status") or "").upper()
            if st not in ("COMPLETED", "FAILED"):
                progress(f"Prisma AIRS: waiting for {name} (up to {opts.airs_timeout}s)")
                scan = client.poll(sub["scan_uuid"], opts.airs_timeout, opts.airs_wait_dynamic)
            evals, viols = client.details(sub["scan_uuid"])
            (raw / f"airs_{name}.json").write_text(json.dumps({"scan": scan, "evaluations": evals, "violations": viols}, indent=2))
            results["skills"][name]["airs"] = airs.normalize(scan, evals, viols, sub["fingerprint"], sub["lookup_hit"])
            progress(f"Prisma AIRS: {name} → {results['skills'][name]['airs']['label']}")
        except Exception as e:  # noqa: BLE001
            results["skills"][name]["airs"] = {"status": "error", "note": str(e)[:400]}
    for name in staged:
        results["skills"][name].setdefault("cisco", {"status": "not_run", "note": "not selected"})
        results["skills"][name].setdefault("nvidia", {"status": "not_run", "note": "not selected"})
        results["skills"][name].setdefault("airs", {"status": "not_run", "note": "not selected"})
    save(run_dir, results)
    if not opts.keep_files:
        progress("Deleting skill files (keeping results only)…")
        delete_skill_files(run_dir)
        results = load(run_dir)
    progress("Done.")
    return results


def refresh_airs(run_dir: Path, progress: Progress = lambda m: None) -> dict:
    """Re-fetch AIRS results for scans that were still partial (dynamic analysis running)."""
    results = load(run_dir)
    missing = config.airs_missing()
    if missing:
        raise RuntimeError(f"Missing in .env: {', '.join(missing)}")
    client = airs.AirsClient()
    for name, s in results["skills"].items():
        a = s.get("airs") or {}
        if not a.get("scan_uuid"):
            continue
        progress(f"Refreshing {name}…")
        scan = client.get(a["scan_uuid"])
        evals, viols = client.details(a["scan_uuid"])
        s["airs"] = airs.normalize(scan, evals, viols, a.get("fingerprint"), a.get("lookup_hit", False))
    save(run_dir, results)
    return results


def _safe_run_dir(run_dir: Path) -> Path:
    """Refuse to delete anything outside runs/."""
    rd = run_dir.resolve()
    if config.RUNS_DIR.resolve() not in rd.parents:
        raise ValueError(f"refusing to delete outside runs/: {rd}")
    return rd


def delete_skill_files(run_dir: Path) -> None:
    """Remove the copied skill files and raw scanner output; keep results.json (verdicts + findings)."""
    rd = _safe_run_dir(run_dir)
    shutil.rmtree(rd / "skills", ignore_errors=True)
    shutil.rmtree(rd / "raw", ignore_errors=True)
    if (rd / "results.json").exists():
        res = load(rd)
        res["files_deleted"] = now()
        save(rd, res)


def delete_run(run_dir: Path) -> None:
    shutil.rmtree(_safe_run_dir(run_dir), ignore_errors=True)


def delete_all_runs() -> int:
    n = 0
    if config.RUNS_DIR.exists():
        for d in config.RUNS_DIR.iterdir():
            if d.is_dir():
                delete_run(d)
                n += 1
    return n
