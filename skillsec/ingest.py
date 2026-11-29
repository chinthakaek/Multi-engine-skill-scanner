"""Safe handling of uploaded skills: zip extraction with guards, and skill discovery."""
from __future__ import annotations

import re
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath

from . import config

IGNORED_DIRS = {"__MACOSX", ".git", "node_modules", ".venv", "venv", "__pycache__"}


class UploadError(ValueError):
    pass


def slug(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")
    return s[:80] or "skill"


def safe_extract(zip_path: Path, dest: Path) -> None:
    """Extract a zip, rejecting path traversal, absolute paths, symlinks and zip bombs."""
    if zip_path.stat().st_size > config.MAX_UPLOAD_MB * 1024 * 1024:
        raise UploadError(f"{zip_path.name}: larger than {config.MAX_UPLOAD_MB} MB")
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile as e:
        raise UploadError(f"{zip_path.name}: not a valid zip ({e})") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > config.MAX_FILES_PER_UPLOAD:
            raise UploadError(f"{zip_path.name}: more than {config.MAX_FILES_PER_UPLOAD} entries")
        total = sum(i.file_size for i in infos)
        if total > config.MAX_UNZIPPED_MB * 1024 * 1024:
            raise UploadError(f"{zip_path.name}: unzips to more than {config.MAX_UNZIPPED_MB} MB")
        dest_resolved = dest.resolve()
        for info in infos:
            name = info.filename
            p = PurePosixPath(name)
            if p.is_absolute() or ".." in p.parts or name.startswith("\\"):
                raise UploadError(f"{zip_path.name}: unsafe path {name!r}")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise UploadError(f"{zip_path.name}: symlinks are not allowed ({name})")
            target = (dest / name).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                raise UploadError(f"{zip_path.name}: unsafe path {name!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)


def discover_skills(root: Path) -> list[Path]:
    """Directories containing a SKILL.md, outermost first; nested skills inside a skill are ignored."""
    found = []
    for md in root.rglob("*"):
        if md.is_file() and md.name.lower() == "skill.md" and not (set(md.relative_to(root).parts) & IGNORED_DIRS):
            found.append(md.parent)
    found = sorted(set(found), key=lambda p: len(p.parts))
    result: list[Path] = []
    for d in found:
        if not any(r == d or r in d.parents for r in result):
            result.append(d)
    return result


def skill_display_name(skill_dir: Path) -> str:
    md = next((p for p in skill_dir.iterdir() if p.name.lower() == "skill.md"), None)
    if md:
        m = re.search(r"^name:\s*['\"]?([^'\"\n]+)", md.read_text(errors="ignore")[:2000], re.M)
        if m:
            return m.group(1).strip()
    return skill_dir.name


def list_files(skill_dir: Path) -> list[str]:
    return sorted(p.relative_to(skill_dir).as_posix() for p in skill_dir.rglob("*")
                  if p.is_file() and not (set(p.relative_to(skill_dir).parts) & IGNORED_DIRS))


def stage_skills(run_dir: Path, uploads: list[tuple[str, bytes]], sample_names: list[str]) -> dict[str, dict]:
    """Copy samples / extract uploads into run_dir/skills/<unique-name>. Returns {name: {path, meta}}."""
    skills_dir = run_dir / "skills"
    incoming = run_dir / "incoming"
    skills_dir.mkdir(parents=True, exist_ok=True)
    incoming.mkdir(parents=True, exist_ok=True)
    staged: dict[str, dict] = {}
    manifest = {}
    mf = config.SAMPLES_DIR / "manifest.json"
    if mf.exists():
        import json
        manifest = json.loads(mf.read_text())

    def add(src_dir: Path, base: str, meta: dict) -> None:
        name, n = slug(base), 2
        while name in staged:
            name, n = f"{slug(base)}-{n}", n + 1
        dst = skills_dir / name
        shutil.copytree(src_dir, dst, ignore=shutil.ignore_patterns(*IGNORED_DIRS, ".DS_Store"))
        staged[name] = {"path": str(dst), "meta": meta}

    for s in sample_names:
        src = config.SAMPLES_DIR / s
        if (src / "SKILL.md").is_file():
            m = manifest.get(s, {})
            add(src, s, {"source": "sample", "truth": m.get("truth", "unknown"),
                         "technique": m.get("technique", ""), "surface": m.get("surface", "")})

    for idx, (filename, data) in enumerate(uploads):
        lower = filename.lower()
        if lower.endswith(".zip"):
            zpath = incoming / f"{idx}-{slug(filename)}"
            zpath.write_bytes(data)
            out = incoming / f"{idx}-x"
            out.mkdir()
            safe_extract(zpath, out)
            skills = discover_skills(out)
            if not skills:
                raise UploadError(f"{filename}: no SKILL.md found inside the zip")
            for sd in skills:
                base = skill_display_name(sd) if sd != out else Path(filename).stem
                add(sd, base, {"source": f"upload:{filename}", "truth": "unknown", "technique": "", "surface": ""})
        elif lower.endswith(".md"):
            tmp = incoming / f"{idx}-md"
            tmp.mkdir()
            (tmp / "SKILL.md").write_bytes(data)
            add(tmp, skill_display_name(tmp) or Path(filename).stem,
                {"source": f"upload:{filename}", "truth": "unknown", "technique": "", "surface": ""})
        else:
            raise UploadError(f"{filename}: upload a .zip of a skill folder or a SKILL.md file")
        if len(staged) > config.MAX_SKILLS_PER_RUN:
            raise UploadError(f"more than {config.MAX_SKILLS_PER_RUN} skills in one run")

    shutil.rmtree(incoming, ignore_errors=True)
    if not staged:
        raise UploadError("no skills selected")
    return staged
