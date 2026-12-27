#!/usr/bin/env python3
"""Build deterministic release-candidate package from clean compatibility sources.
Never deploys, never includes credentials/raw events/vendor ESCU content."""
from __future__ import annotations
import gzip, hashlib, io, json, os, re, shutil, tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
STAGE_NAME = "Linux_Auditd_ESCompatibility_2026-12-27"
VERSION = "1.0.0"
DATE = "2026-12-27"

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def file_sha(path: Path) -> str:
    return sha(path.read_bytes())

def write_deterministic_tar(src_dir: Path, arcroot: str, target: Path) -> dict:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        for p in sorted(src_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(src_dir).as_posix()
            data = p.read_bytes()
            info = tarfile.TarInfo(f"{arcroot}/{rel}")
            info.size = len(data); info.mtime = 0; info.mode = 0o644; info.uid = 0; info.gid = 0; info.uname = ""; info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    return {"file": target.name, "sha256": file_sha(target), "bytes": target.stat().st_size}

def copy_clean(src: Path, dst: Path):
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(src)
        # Explicit clean allow-list for the compatibility TA
        if src.name == "TA_ixe_compat" and not (rel.parts[0] in ("default", "metadata") or rel.as_posix() == "metadata/default.meta"):
            raise RuntimeError(f"Unexpected TA file: {rel}")
        q = dst / rel
        q.parent.mkdir(parents=True, exist_ok=True)
        q.write_bytes(p.read_bytes())

def build():
    if DIST.exists():
        shutil.rmtree(DIST)
    stage = DIST / STAGE_NAME
    # TA app
    ta_dst = stage / "TA_ixe_compat"
    copy_clean(ROOT / "TA_ixe_compat", ta_dst)
    # model and macro override
    (stage / "model").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "Linux_Auditd_Compat.json", stage / "model" / "Linux_Auditd_Compat.json")
    (stage / "ESCU").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "ESCU" / "local" / "macros.conf", stage / "ESCU" / "linux_auditd_local_macros.conf")
    # package-specific README (all internal links resolve; source repo docs are referenced by name)
    (stage / "README.md").write_text("""# Linux Auditd ESCU Compatibility release candidate

Status: **NOT READY** for production promotion. Built 2026-12-27; version 1.0.0.

## Contents

- `TA_ixe_compat/` — extraction app (props, transforms, app.conf, metadata).
- `model/Linux_Auditd_Compat.json` — clean single-root model source (121 declared fields).
- `ESCU/linux_auditd_local_macros.conf` — separately mergeable `[linux_auditd]` override stanza.
- `MANIFEST.json` and `SHA256SUMS` — hashes and package status.

See the source repository's `PRODUCTION-QUALIFICATION.md`, `DEPLOYMENT.md`, `ROLLBACK.md`, `RUNNER.md`, `SIZING.md`, `KNOWN-GAPS.md`, and `RELEASE-NOTES.md` for the full qualification record before staging. Do not enable ESCU rules, dispatch alerts, or deploy this candidate to production while the blockers in the qualification record remain open.
""", encoding="utf-8")
    # manifest
    files = {}
    for p in sorted(stage.rglob("*")):
        if p.is_file():
            files[p.relative_to(stage).as_posix()] = file_sha(p)
    model = json.loads((stage / "model" / "Linux_Auditd_Compat.json").read_text())
    manifest = {
        "package": STAGE_NAME,
        "version": VERSION,
        "date_utc": DATE,
        "status": "RELEASE CANDIDATE - NOT READY (rule branch fixtures, model msg dependency and cross-source Risk rule unresolved; clean-install/upgrade/rollback not lab-verified)",
        "contents": files,
        "model": {"modelName": model.get("modelName"), "displayName": model.get("displayName"), "objects": len(model.get("objects", [])), "fields": len(model["objects"][0]["fields"])},
        "notes": [
            "Preserves released Linux_Auditd standalone model; no existing local configuration is modified by this tree.",
            "No credentials, host keys, raw events, or vendor ESCU SPL are included.",
            "Merge ESCU/linux_auditd_local_macros.conf into DA-ESS-ContentUpdate/local/macros.conf after backup; do not replace the file blindly.",
            "Model acceleration was enabled in the lab for validation; production enablement requires separate review and sizing."
        ]
    }
    (stage / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # deterministic tarballs
    ta_tgz = DIST / f"TA_ixe_compat-{VERSION}.tgz"
    ta_meta = write_deterministic_tar(ta_dst, "TA_ixe_compat", ta_tgz)
    all_tgz = DIST / f"{STAGE_NAME}.tar.gz"
    all_meta = write_deterministic_tar(stage, STAGE_NAME, all_tgz)
    # checksums: stage tree file sums, plus a dist-level sums file for tarballs
    sums = []
    for p in sorted(stage.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            sums.append(f"{file_sha(p)}  {p.relative_to(stage).as_posix()}")
    (stage / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    dist_sums = []
    for p in (ta_tgz, all_tgz, stage / "SHA256SUMS", stage / "MANIFEST.json"):
        dist_sums.append(f"{file_sha(p)}  {p.relative_to(DIST).as_posix()}")
    (DIST / "SHA256SUMS").write_text("\n".join(dist_sums) + "\n", encoding="utf-8")
    # secret/forbidden scan over stage files
    forbidden = [re.compile(r"(?i)(password\s*=|\.password\s*=|passwd\s*=|secret\s*=)"),
                 re.compile(r"(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")]
    hits = []
    for p in stage.rglob("*"):
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for pat in forbidden:
                if pat.search(text):
                    hits.append({"file": p.relative_to(stage).as_posix(), "pattern": pat.pattern})
    if hits:
        raise RuntimeError(f"Forbidden secret pattern found in package: {hits}")
    return {"stage": str(stage), "ta_tgz": ta_meta, "all_tgz": all_meta,
            "manifest": manifest, "secret_scan_hits": hits,
            "files": len(files)}

if __name__ == "__main__":
    print(json.dumps(build(), indent=2, sort_keys=True))
