"""Prisma AIRS AI Skill Security client.

Follows PANW's documented scan-skill.sh flow:
fingerprint -> POST /lookup -> POST /upload-url -> PUT zip -> POST /artifact-scans -> poll GET,
then pulls /evaluations and /rule-violations for per-rule results.
Credentials come only from the environment (.env); they are never logged or stored in results.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

_CRC_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if _c & 1 else _c >> 1
    _CRC_TABLE.append(_c)


def crc32c_b64(data: bytes) -> str:
    """Base64 big-endian CRC32C (same as `gcloud storage hash` crc32c_hash)."""
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return base64.b64encode((crc ^ 0xFFFFFFFF).to_bytes(4, "big")).decode()


def fingerprint(skill_dir: Path) -> str:
    """SHA-256 over sorted '<rel_path>:<git blob sha1>\\n' lines (PANW calc_aggregate_fingerprint)."""
    files = sorted((q for q in skill_dir.rglob("*") if q.is_file()),
                   key=lambda q: q.relative_to(skill_dir).as_posix().encode())
    lines = []
    for p in files:
        content = p.read_bytes()
        blob = hashlib.sha1(b"blob %d\x00" % len(content) + content).hexdigest()
        lines.append(f"{p.relative_to(skill_dir).as_posix()}:{blob}\n")
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def zip_bytes(skill_dir: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(skill_dir.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(skill_dir).as_posix())
    return buf.getvalue()


class AirsClient:
    def __init__(self) -> None:
        self.base = os.getenv("MODEL_SECURITY_API_ENDPOINT",
                              "https://api.sase.paloaltonetworks.com/aims/data").rstrip("/")
        self.token_url = os.getenv("MODEL_SECURITY_TOKEN_ENDPOINT",
                                   "https://auth.apps.paloaltonetworks.com/oauth2/access_token")
        self.scope = os.getenv("MODEL_SECURITY_SCOPE_NAME", "workspace_default")
        self.scsg = os.environ["AIRS_SCSG_UUID"]
        self.token = os.getenv("MODEL_SECURITY_ACCESS_TOKEN") or self._get_token()

    def _get_token(self) -> str:
        cid = os.environ["MODEL_SECURITY_CLIENT_ID"]
        secret = os.environ["MODEL_SECURITY_CLIENT_SECRET"]
        tsg = os.getenv("MODEL_SECURITY_TSG_ID")
        if not tsg:
            m = re.match(r"^[^@]+@([^.]+)\.iam\.panserviceaccount\.com$", cid)
            if not m:
                raise RuntimeError("Set MODEL_SECURITY_TSG_ID in .env (cannot derive it from the client ID)")
            tsg = m.group(1)
        req = urllib.request.Request(
            self.token_url, method="POST",
            data=urllib.parse.urlencode({"grant_type": "client_credentials", "scope": f"tsg_id:{tsg}"}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Authorization": "Basic " + base64.b64encode(f"{cid}:{secret}".encode()).decode()})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                tok = json.load(r).get("access_token")
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"AIRS token request failed (HTTP {e.code}). Check the credentials in .env") from None
        if not tok:
            raise RuntimeError("AIRS token response had no access_token")
        return tok

    def api(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        headers = {"Authorization": f"Bearer {self.token}", "x-workspace-id": self.scope}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            txt = e.read().decode(errors="ignore")
            try:
                return e.code, json.loads(txt)
            except json.JSONDecodeError:
                return e.code, {"error": txt[:400]}

    def submit(self, skill_dir: Path, name: str) -> dict:
        fp = fingerprint(skill_dir)
        code, scan = self.api("POST", "/v1/artifact-scans/lookup", {"fingerprint": fp, "scsg_uuid": self.scsg})
        if code == 201:
            return {"fingerprint": fp, "scan_uuid": scan.get("uuid"), "lookup_hit": True, "scan": scan}
        if not (code == 404 or 500 <= code < 600):
            raise RuntimeError(f"lookup failed (HTTP {code}): {scan}")
        code, up = self.api("POST", "/v1/artifact-scans/upload-url")
        if code != 200:
            raise RuntimeError(f"upload-url failed (HTTP {code}): {up}")
        data = zip_bytes(skill_dir)
        put = urllib.request.Request(up["upload_url"], data=data, method="PUT", headers=up.get("upload_headers") or {})
        with urllib.request.urlopen(put, timeout=180) as r:
            if not 200 <= r.status < 300:
                raise RuntimeError(f"upload failed (HTTP {r.status})")
        code, scan = self.api("POST", "/v1/artifact-scans", {
            "scsg_uuid": self.scsg, "artifact_type": "SKILL", "name": f"skillsec-{name}"[:120],
            "upload": {"scan_uuid": up["scan_uuid"], "checksum_crc32c": crc32c_b64(data)}})
        if code not in (200, 201):
            raise RuntimeError(f"create scan failed (HTTP {code}): {scan}")
        return {"fingerprint": fp, "scan_uuid": up["scan_uuid"], "lookup_hit": False, "scan": scan}

    def get(self, scan_uuid: str) -> dict:
        code, scan = self.api("GET", f"/v1/artifact-scans/{scan_uuid}")
        if code != 200:
            raise RuntimeError(f"get scan failed (HTTP {code}): {scan}")
        return scan

    def poll(self, scan_uuid: str, timeout: int, wait_for_dynamic: bool, interval: int = 5) -> dict:
        deadline = time.time() + timeout
        while True:
            scan = self.get(scan_uuid)
            st = (scan.get("status") or "").upper()
            done = st in ("COMPLETED", "FAILED")
            static_ready = st.startswith("PARTIAL") and scan.get("eval_outcome")
            if done or (static_ready and not wait_for_dynamic) or time.time() >= deadline:
                return scan
            time.sleep(interval)

    def _paged(self, path: str, key: str) -> list[dict]:
        out, skip = [], 0
        while True:
            code, page = self.api("GET", f"{path}?limit=100&skip={skip}")
            if code != 200:
                return out
            items = page.get(key) or []
            out.extend(items)
            if len(items) < 100:
                return out
            skip += 100

    def details(self, scan_uuid: str) -> tuple[list[dict], list[dict]]:
        return (self._paged(f"/v1/artifact-scans/{scan_uuid}/evaluations", "evaluations"),
                self._paged(f"/v1/artifact-scans/{scan_uuid}/rule-violations", "violations"))


def normalize(scan: dict, evals: list[dict], viols: list[dict], fp: str | None, lookup_hit: bool) -> dict:
    status = (scan.get("status") or "").upper()
    outcome = scan.get("eval_outcome")
    if status == "FAILED":
        verdict, label = "error", "Scan failed"
    elif outcome == "BLOCKED":
        verdict, label = "flag", "Blocked"
    elif outcome == "ALLOWED":
        verdict, label = "pass", "Allowed"
    else:
        verdict, label = "pending", status.title() or "Pending"
    rules = sorted(({
        "name": e.get("rule_name"), "type": (e.get("analysis_type") or "").title(),
        "result": e.get("result"), "state": e.get("rule_instance_state"), "violations": e.get("violation_count"),
    } for e in evals), key=lambda r: (r["type"] != "Static", r["result"] != "FAILED", r["name"] or ""))
    findings = [{
        "severity": "BLOCKING" if "BLOCK" in (v.get("rule_instance_state") or "").upper() else "ALERT",
        "rule": v.get("rule_name"), "title": v.get("threat") or v.get("description") or v.get("rule_name"),
        "category": v.get("threat"), "file": v.get("file"), "line": None,
        "detail": v.get("threat_description") or v.get("description"),
    } for v in viols]
    failed = sum(1 for r in rules if r["result"] == "FAILED")
    return {
        "status": "done" if status in ("COMPLETED", "FAILED") else "partial",
        "verdict": verdict, "label": label,
        "score": f"{failed} of {len(rules)} rules failed" if rules else None,
        "mode": "static + dynamic sandbox" + ("" if status in ("COMPLETED", "FAILED") else " (dynamic running)"),
        "scan_uuid": scan.get("uuid"), "scan_status": status, "fingerprint": fp, "lookup_hit": lookup_hit,
        "seconds": scan.get("duration_seconds"), "rules": rules, "findings": findings,
    }
