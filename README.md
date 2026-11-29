# SkillSec: multi-engine skill scanner

A local Streamlit app that scans agent skills (SKILL.md plus scripts) with several security engines in one pass:
**Prisma AIRS AI Skill Security**, **NVIDIA SkillSpector** and **Cisco skill-scanner**. Each engine looks at skills
differently (rules, dataflow, LLM review, sandbox detonation), so the app runs whichever engines you have available and
shows all their verdicts and findings in one view.

![SkillSec results view: verdicts and findings from three engines for the bundled test samples](docs/screenshot.png)

## Setup (once)
```bash
cd SkillSec
./setup.sh                 # creates .venv (app), .venv-cisco, .venv-nvidia
cp .env.example .env       # then fill in your AIRS credentials
```

`.env` (same folder, git-ignored, never shown in the UI):
```
MODEL_SECURITY_CLIENT_ID=sa@<tsg_id>.iam.panserviceaccount.com
MODEL_SECURITY_CLIENT_SECRET=...
AIRS_SCSG_UUID=<supply chain security group uuid>
```

## Run
```bash
./run.sh                   # opens http://localhost:8501
```

## Using it
1. **Choose skills:** upload a `.zip` of a skill folder, a zip containing many skill folders, or a bare `SKILL.md`.
   You can also pick from the bundled inert test samples.
2. **Pick scanners** in the sidebar (unavailable ones are greyed out with the reason) and press **Run scan**.
3. **Results:**
   - The summary table shows each engine's verdict. An optional **Label** column (benign/malicious) adds per-engine detection rates for known samples.
   - Per-skill **Findings** from every engine, plus **Prisma AIRS rules** (static and dynamic).
   - **Files** lets you view any file and download the skill as a .zip.
   - Export to JSON or CSV.
4. **Prisma AIRS dynamic analysis** can take up to ~45 min on first scan. Use **🔄 Refresh AIRS results** later, or
   turn on *Wait for dynamic results* in Options.
5. **Past runs** are saved in `runs/<run-id>/`: `results.json` holds verdicts, findings and labels, `skills/` holds the skill copies and `raw/` holds the scanner output.
   Reload them from the sidebar, or open one directly with `http://localhost:8501/?run=<run-id>`.
6. **Deleting:**
   - In the sidebar, **🗑 Manage stored runs** deletes one run's files (keeping its results), a whole run, or every run.
   - The results view has **Delete skill files** and **Delete this run** buttons.
   - To keep nothing on disk, turn off **Options → Keep skill files after the scan**.
   - Prisma AIRS keeps its own scan history in Strata Cloud Manager, which this app does not delete.

## Notes
- **Corporate SSL decryption:** on networks that decrypt TLS, Python tools reject the re-signed certificates ("Connection error" / "self-signed certificate in certificate chain").
  `setup.sh` installs **truststore** and a startup hook in each venv, so the app and both scanners trust the macOS keychain, including corporate CAs.
  If you created the venvs before this was added, re-run `./setup.sh`.
- **Skills are never executed locally.** The open-source scanners do static analysis only, and AIRS runs its sandbox in the cloud.
- **Uploads are checked** for path traversal, symlinks, size (100 MB zipped / 500 MB unzipped) and skill count (100).
- **LLM modes are off by default** and are toggled per scanner in Options:
  - **Cisco `--use-llm`** adds an LLM-as-judge (`SKILL_SCANNER_LLM_API_KEY`, optional `SKILL_SCANNER_LLM_MODEL`).
    Cisco recommends it for every setup and says rules alone catch about 8%, so rules-only Cisco results understate it.
  - **SkillSpector** adds LLM semantic analysis (`SKILLSPECTOR_PROVIDER`, e.g. `anthropic`, plus that provider's key such as `ANTHROPIC_API_KEY`).
  - Both send skill content to the LLM provider (unless you use a local model) and cost tokens.
- **AIRS secrets are stripped** from the environment passed to the open-source scanner processes.
- **The app binds to localhost only** (`.streamlit/config.toml`). If you host it for others, put SSO in front of it.
  Otherwise anyone who can reach it can use your AIRS tenant.
- **`samples/` are inert test fixtures.** Samples 03–07 contain malicious *patterns*: never install them into an agent. Samples 01, 02 and 08 are benign controls.
