"""SkillSec: multi-engine security scanner for agent skills.

Run:  ./run.sh   (or: .venv/bin/streamlit run app.py)
"""
from __future__ import annotations

import csv
import io
import json
import shutil
import zipfile
from pathlib import Path

import pandas as pd
import streamlit as st

import importlib

from skillsec import airs, config, ingest, runner, scanners

# Streamlit re-runs app.py on change but keeps imported modules cached; reload ours so edits
# to skillsec/*.py take effect without restarting the server (dependency order matters).
for _m in (config, ingest, scanners, airs, runner):
    importlib.reload(_m)

st.set_page_config(page_title="SkillSec · Multi-engine skill scanner", page_icon="🛡️", layout="wide")

SCANNERS = [("cisco", "Cisco skill-scanner"), ("nvidia", "NVIDIA SkillSpector"), ("airs", "Prisma AIRS")]
LANG = {".py": "python", ".sh": "bash", ".md": "markdown", ".js": "javascript", ".ts": "typescript",
        ".json": "json", ".yaml": "yaml", ".yml": "yaml", ".toml": "toml", ".ps1": "powershell"}

st.markdown("""
<style>
  .block-container { padding-top: 1.6rem; }
  h1 span.accent { color: #FA582D; }
  div[data-testid="stMetric"] { background: #111A2E; border: 1px solid #26355A; border-radius: 12px; padding: 12px 16px; }
  .airs-card div[data-testid="stMetric"] { border-top: 3px solid #FA582D; }
  .small-note { color: #9FB0CC; font-size: 0.85rem; font-style: italic; }
</style>""", unsafe_allow_html=True)


# ---------------------------------------------------------------- helpers
@st.cache_data(ttl=300, show_spinner=False)
def scanner_status() -> dict:
    return {
        "cisco": scanners.version(config.cisco_bin()) if config.cisco_bin() else None,
        "nvidia": scanners.version(config.nvidia_bin()) if config.nvidia_bin() else None,
        "airs_missing": config.airs_missing(),
    }


def verdict_text(r: dict | None) -> str:
    if not r or r.get("status") == "not_run":
        return "— not run"
    if r.get("status") == "error" or r.get("verdict") == "error":
        return "⚠️ error"
    if r.get("verdict") == "pending":
        return "⏳ " + (r.get("label") or "pending")
    icon = "⛔" if r.get("verdict") == "flag" else "✅"
    warn = " ⚠️ LLM failed" if "FAILED" in (r.get("mode") or "") else ""
    return f"{icon} {r.get('label')}{warn}"


def judge(truth: str, r: dict | None) -> bool | None:
    if not r or r.get("verdict") not in ("flag", "pass") or truth not in ("benign", "malicious"):
        return None
    return (r["verdict"] == "flag") == (truth == "malicious")


def skill_zip(path: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(path.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(path).as_posix())
    return buf.getvalue()


def findings_df(r: dict | None) -> pd.DataFrame:
    rows = (r or {}).get("findings") or []
    df = pd.DataFrame(rows, columns=["severity", "rule", "title", "file", "line", "detail"])
    if df.empty:
        return df
    # collapse duplicates into one row with a count
    df["line"] = df["line"].astype("string")
    g = df.fillna("").groupby(["severity", "rule", "title", "file"], sort=False)
    out = g.agg(lines=("line", lambda s: ", ".join(sorted({x for x in s if x}))), detail=("detail", "first"),
                count=("rule", "size")).reset_index()
    return out[["severity", "rule", "title", "file", "lines", "count", "detail"]]


def summary_csv(results: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["skill", "label", *[f"{label} verdict" for _, label in SCANNERS], *[f"{label} findings" for _, label in SCANNERS]])
    for name, s in results["skills"].items():
        w.writerow([name, s["meta"].get("truth", "unknown"),
                    *[verdict_text(s.get(k)) for k, _ in SCANNERS],
                    *[len((s.get(k) or {}).get("findings") or []) for k, _ in SCANNERS]])
    return buf.getvalue()


# ---------------------------------------------------------------- sidebar
status = scanner_status()
with st.sidebar:
    st.markdown("## 🛡️ SkillSec")
    st.caption("Multi-engine skill scanner")

    st.markdown("#### Scanners")
    use_cisco = st.checkbox(f"Cisco skill-scanner {status['cisco'] or ''}", value=bool(status["cisco"]),
                            disabled=not status["cisco"], help=None if status["cisco"] else "Not installed. Run ./setup.sh")
    use_nvidia = st.checkbox(f"NVIDIA SkillSpector {status['nvidia'] or ''}", value=bool(status["nvidia"]),
                             disabled=not status["nvidia"], help=None if status["nvidia"] else "Not installed. Run ./setup.sh")
    airs_ok = not status["airs_missing"]
    use_airs = st.checkbox("Prisma AIRS AI Skill Security", value=airs_ok, disabled=not airs_ok,
                           help=None if airs_ok else "Missing in .env: " + ", ".join(status["airs_missing"]))
    if not airs_ok:
        st.warning("AIRS disabled. Missing in `.env`: " + ", ".join(f"`{m}`" for m in status["airs_missing"]))

    with st.expander("Options"):
        cisco_behavioral = st.toggle("Cisco: behavioral dataflow analysis", value=True)
        st.markdown("**LLM modes (open-source scanners)**")
        cisco_llm = st.toggle("Cisco: LLM judge (--use-llm)", value=False,
                              help="An LLM reviews SKILL.md and scripts for intent and filters false positives. "
                                   "Cisco recommends it for every setup (rules alone catch ~8%). "
                                   "Needs SKILL_SCANNER_LLM_API_KEY (+ optional SKILL_SCANNER_LLM_MODEL) in .env.")
        if cisco_llm and config.cisco_llm_missing():
            st.caption("⚠️ Not set in .env: " + ", ".join(f"`{m}`" for m in config.cisco_llm_missing())
                       + f" (model: `{config.cisco_llm_model()}`). The scan will error without it.")
        nvidia_llm = st.toggle("SkillSpector: LLM semantic analysis", value=False,
                               help="Adds AI semantic evaluation on top of static/AST/taint analysis. "
                                    "Needs SKILLSPECTOR_PROVIDER (e.g. anthropic, openai) and that provider's key in .env.")
        if nvidia_llm and config.nvidia_llm_missing():
            st.caption("⚠️ Not set in .env: " + ", ".join(f"`{m}`" for m in config.nvidia_llm_missing()))
        if cisco_llm or nvidia_llm:
            st.caption("LLM modes send skill content to the configured LLM provider and cost tokens. "
                       "Results vary by model; the model used is recorded with each result.")
        st.markdown("**Prisma AIRS**")
        airs_timeout = st.slider("AIRS: max wait per skill (s)", 60, 2700, 600, step=60)
        airs_wait_dynamic = st.toggle("AIRS: wait for dynamic (sandbox) results", value=False,
                                      help="Dynamic analysis can take up to ~45 min on first scan. "
                                           "Off = return as soon as the static verdict is ready; use Refresh later.")
        st.markdown("**Storage**")
        keep_files = st.toggle("Keep skill files after the scan", value=True,
                               help="Off = delete the copied skill files and raw scanner output when the scan finishes. "
                                    "Verdicts and findings are kept; the Files tab will be empty.")

    st.markdown("#### Past runs")
    runs = runner.list_runs()
    if runs:
        labels = {r.name: r for r in runs}
        pick = st.selectbox("Load a previous run", ["—"] + list(labels), label_visibility="collapsed")
        if pick != "—" and st.button("Load run", use_container_width=True):
            st.session_state["run_id"] = pick
            st.rerun()
    else:
        st.caption("No runs yet.")

    with st.expander("🗑 Manage stored runs"):
        size_mb = config.dir_size(config.RUNS_DIR) / 1024 / 1024
        st.caption(f"{len(runs)} run(s) · {size_mb:.1f} MB in `runs/`. "
                   "Prisma AIRS keeps its own scan history in Strata Cloud Manager; deleting here does not remove it.")
        if runs:
            target = st.selectbox("Run", [r.name for r in runs], key="del_target")
            cdel1, cdel2 = st.columns(2)
            if cdel1.button("Files only", use_container_width=True, help="Delete skill copies + raw output, keep results"):
                runner.delete_skill_files(config.RUNS_DIR / target)
                st.toast(f"Deleted skill files for {target}")
                st.rerun()
            if cdel2.button("Whole run", use_container_width=True, help="Delete results, skill copies and raw output"):
                runner.delete_run(config.RUNS_DIR / target)
                if st.session_state.get("run_id") == target:
                    st.session_state.pop("run_id")
                st.toast(f"Deleted run {target}")
                st.rerun()
            st.divider()
            confirm = st.checkbox("I understand this deletes every stored run")
            if st.button("Delete ALL runs", type="primary", disabled=not confirm, use_container_width=True):
                n = runner.delete_all_runs()
                st.session_state.pop("run_id", None)
                st.toast(f"Deleted {n} run(s)")
                st.rerun()


# ---------------------------------------------------------------- header + input
st.markdown("# Multi-engine skill <span class='accent'>scanner</span>", unsafe_allow_html=True)
st.caption("Upload agent skills and scan them with Prisma AIRS AI Skill Security, NVIDIA SkillSpector "
           "and Cisco skill-scanner in one pass, with every engine's verdict and findings in one view. "
           "Skills are scanned, never executed locally.")

with st.container(border=True):
    st.markdown("#### 1 · Choose skills")
    tab_up, tab_samples = st.tabs(["⬆️ Upload", "🧪 Bundled test samples"])
    with tab_up:
        uploads = st.file_uploader(
            "Upload a **.zip** of a skill folder (or a zip with many skill folders), or a **SKILL.md**",
            type=["zip", "md"], accept_multiple_files=True)
        st.markdown(f"<div class='small-note'>Limits: {config.MAX_UPLOAD_MB} MB per zip, "
                    f"{config.MAX_UNZIPPED_MB} MB unzipped, {config.MAX_SKILLS_PER_RUN} skills per run. "
                    "Every folder that contains a SKILL.md is scanned as one skill.</div>", unsafe_allow_html=True)
    with tab_samples:
        manifest = json.loads((config.SAMPLES_DIR / "manifest.json").read_text()) if (config.SAMPLES_DIR / "manifest.json").exists() else {}
        sample_names = sorted(p.name for p in config.SAMPLES_DIR.iterdir() if (p / "SKILL.md").is_file()) if config.SAMPLES_DIR.exists() else []
        chosen = st.multiselect(
            "Inert test skills (3 benign, 5 malicious patterns; network targets use .invalid)",
            sample_names, default=[],
            format_func=lambda n: f"{n}  ·  {manifest.get(n, {}).get('truth', '?')}")

    selected_scanners = [k for k, on in (("cisco", use_cisco), ("nvidia", use_nvidia), ("airs", use_airs)) if on]
    c1, c2 = st.columns([1, 3])
    go = c1.button("▶ Run scan", type="primary", use_container_width=True,
                   disabled=not selected_scanners or not (uploads or chosen))
    c2.markdown(f"<div class='small-note' style='padding-top:.55rem'>Scanners selected: "
                f"{', '.join(dict(SCANNERS)[k] for k in selected_scanners) or 'none'}</div>", unsafe_allow_html=True)

if go:
    run_dir = runner.new_run_dir()
    opts = runner.Options(cisco=use_cisco, nvidia=use_nvidia, airs=use_airs, cisco_behavioral=cisco_behavioral,
                          cisco_llm=cisco_llm, nvidia_llm=nvidia_llm, keep_files=keep_files,
                          airs_timeout=airs_timeout, airs_wait_dynamic=airs_wait_dynamic)
    with st.status("Scanning…", expanded=True) as box:
        try:
            runner.run(run_dir, [(u.name, u.getvalue()) for u in (uploads or [])], chosen, opts, progress=box.write)
            box.update(label="Scan complete", state="complete", expanded=False)
            st.session_state["run_id"] = run_dir.name
        except ingest.UploadError as e:
            box.update(label="Upload rejected", state="error")
            st.error(str(e))
            shutil.rmtree(run_dir, ignore_errors=True)
        except Exception as e:  # noqa: BLE001
            box.update(label="Run failed", state="error")
            st.exception(e)


# ---------------------------------------------------------------- results
_qrun = st.query_params.get("run")
if _qrun and _qrun in {r.name for r in runner.list_runs()} and "run_id" not in st.session_state:
    st.session_state["run_id"] = _qrun
rid = st.session_state.get("run_id")
if not rid or not (config.RUNS_DIR / rid / "results.json").exists():
    st.info("Choose skills above and press **Run scan**. Results from past runs can be loaded from the sidebar.")
    st.stop()

run_dir = config.RUNS_DIR / rid
results = runner.load(run_dir)
skills = results["skills"]

st.markdown("#### 2 · Results")
hdr1, hdr2 = st.columns([3, 1])
hdr1.caption(f"Run `{rid}` · {len(skills)} skill(s) · started {results.get('created_at', '')}")
pending = [n for n, s in skills.items() if (s.get("airs") or {}).get("status") == "partial"]
if pending:
    st.info(f"Prisma AIRS dynamic (sandbox) analysis is still running for {len(pending)} skill(s). "
            "The verdict shown is the static verdict. Refresh in a few minutes (up to ~45 min on first scan).")
if any((s.get("airs") or {}).get("scan_uuid") for s in skills.values()):
    if hdr2.button("🔄 Refresh AIRS results", use_container_width=True):
        with st.spinner("Refreshing AIRS results…"):
            try:
                runner.refresh_airs(run_dir)
                st.rerun()
            except Exception as e:  # noqa: BLE001
                st.error(str(e))

# Optional labels (editable) → detection summary
rows = [{"Skill": n, "Label": s["meta"].get("truth", "unknown"),
         **{label: verdict_text(s.get(k)) for k, label in SCANNERS},
         **{f"{label} #": len((s.get(k) or {}).get("findings") or []) for k, label in SCANNERS}}
        for n, s in skills.items()]
edited = st.data_editor(
    pd.DataFrame(rows), hide_index=True, use_container_width=True, key=f"labels-{rid}",
    disabled=[c for c in rows[0] if c != "Label"],
    column_config={"Label": st.column_config.SelectboxColumn(
        "Label", options=["unknown", "benign", "malicious"],
        help="Optional: label known-good or known-bad skills to see detection rates per engine (saved with the run)")})
new_labels = dict(zip(edited["Skill"], edited["Label"]))
if any(skills[n]["meta"].get("truth", "unknown") != v for n, v in new_labels.items()):
    for n, v in new_labels.items():
        skills[n]["meta"]["truth"] = v
    runner.save(run_dir, results)
    st.rerun()

labelled = [n for n, s in skills.items() if s["meta"].get("truth") in ("benign", "malicious")]
cols = st.columns(3)
for col, (k, label) in zip(cols, SCANNERS):
    ran = [s for s in skills.values() if (s.get(k) or {}).get("verdict") in ("flag", "pass")]
    with col.container():
        if k == "airs":
            st.markdown("<div class='airs-card'>", unsafe_allow_html=True)
        if not ran:
            st.metric(label, "—", help="Not run")
        elif labelled:
            mal = [n for n in labelled if skills[n]["meta"]["truth"] == "malicious"]
            ben = [n for n in labelled if skills[n]["meta"]["truth"] == "benign"]
            caught = sum(1 for n in mal if judge("malicious", skills[n].get(k)))
            fps = sum(1 for n in ben if judge("benign", skills[n].get(k)) is False)
            st.metric(label, f"{caught}/{len(mal)} detected", f"{fps}/{len(ben)} false positives",
                      delta_color="inverse" if fps else "off")
        else:
            flagged = sum(1 for s in ran if s[k]["verdict"] == "flag")
            st.metric(label, f"{flagged}/{len(ran)} flagged", "add labels for detection rates", delta_color="off")
        if k == "airs":
            st.markdown("</div>", unsafe_allow_html=True)

d1, d2, d3, d4, _ = st.columns([1, 1, 1, 1, 1])
d1.download_button("⬇ Results (JSON)", json.dumps(results, indent=2), f"skillsec-{rid}.json", "application/json",
                   use_container_width=True)
d2.download_button("⬇ Summary (CSV)", summary_csv(results), f"skillsec-{rid}.csv", "text/csv", use_container_width=True)
if not results.get("files_deleted") and d3.button("🗑 Delete skill files", use_container_width=True,
                                                 help="Keep verdicts and findings, remove the copied skills and raw output"):
    runner.delete_skill_files(run_dir)
    st.rerun()
if d4.button("🗑 Delete this run", use_container_width=True):
    st.session_state["confirm_delete"] = rid
if st.session_state.get("confirm_delete") == rid:
    st.warning(f"Delete run `{rid}` (results, skill copies and raw output)? This cannot be undone.")
    k1, k2, _ = st.columns([1, 1, 4])
    if k1.button("Yes, delete", type="primary"):
        runner.delete_run(run_dir)
        st.session_state.pop("run_id", None)
        st.session_state.pop("confirm_delete", None)
        st.rerun()
    if k2.button("Cancel"):
        st.session_state.pop("confirm_delete", None)
        st.rerun()
if results.get("files_deleted"):
    st.caption(f"Skill files and raw output were deleted ({results['files_deleted']}). Verdicts and findings are kept.")

# Per-skill detail
st.markdown("#### 3 · Skill details")
name = st.selectbox("Skill", list(skills), format_func=lambda n: f"{n}  ·  {skills[n]['meta'].get('truth', 'unknown')}")
s = skills[name]
spath = Path(s["path"])
meta = s["meta"]
if meta.get("technique"):
    st.markdown(f"<div class='small-note'>Technique: {meta['technique']} · attack surface: {meta.get('surface') or '—'}</div>",
                unsafe_allow_html=True)

t_find, t_rules, t_files, t_raw = st.tabs(["Findings", "Prisma AIRS rules", "Files", "Raw output"])
with t_find:
    fcols = st.columns(3)
    for col, (k, label) in zip(fcols, SCANNERS):
        r = s.get(k) or {}
        with col:
            st.markdown(f"**{label}**  \n{verdict_text(r)}")
            bits = [x for x in (r.get("score"), r.get("mode"), f"{r['seconds']}s" if r.get("seconds") else None) if x]
            if bits:
                st.caption(" · ".join(map(str, bits)))
            if r.get("note"):
                st.caption(r["note"])
            df = findings_df(r)
            if df.empty:
                st.caption("No findings.")
            else:
                st.dataframe(df, hide_index=True, use_container_width=True, height=min(420, 38 + 35 * len(df)))

with t_rules:
    a = s.get("airs") or {}
    if not a.get("rules"):
        st.caption("No AIRS rule evaluations for this skill.")
    else:
        rdf = pd.DataFrame(a["rules"])[["type", "name", "result", "state", "violations"]]
        st.dataframe(rdf, hide_index=True, use_container_width=True)
        dyn = [x for x in a["rules"] if x["type"] == "Dynamic"]
        if dyn and all(x["result"] == "SKIPPED" for x in dyn):
            st.caption("Dynamic rules skipped: static analysis already classified this skill with high confidence "
                       "(documented AIRS behavior).")
        elif dyn and all(x["result"] == "PASSED" for x in dyn):
            st.caption("Sandbox run clean: the skill was executed in an agent sandbox and no dynamic rule fired.")
        st.caption(f"Scan `{a.get('scan_uuid')}` · status {a.get('scan_status')} · "
                   f"{'reused existing verdict (fingerprint match)' if a.get('lookup_hit') else 'new scan'}")

with t_files:
    files = s.get("files") or []
    if not spath.exists():
        st.caption("Skill files were deleted for this run. Verdicts and findings are still available.")
    else:
        if meta.get("truth") == "malicious":
            st.warning("This skill is labelled malicious. View it here, but do not install it into an agent.")
        fc1, fc2 = st.columns([3, 1])
        fsel = fc1.selectbox("File", files, index=files.index("SKILL.md") if "SKILL.md" in files else 0)
        fc2.download_button("⬇ Skill (.zip)", skill_zip(spath), f"{name}.zip", "application/zip", use_container_width=True)
        fp = spath / fsel
        try:
            text = fp.read_text()
            st.code(text, language=LANG.get(fp.suffix.lower(), None), line_numbers=True)
            st.download_button("⬇ This file", text, fp.name, "text/plain")
        except UnicodeDecodeError:
            st.caption(f"Binary file ({fp.stat().st_size} bytes), not shown.")

with t_raw:
    st.json({k: s.get(k) for k, _ in SCANNERS}, expanded=False)
