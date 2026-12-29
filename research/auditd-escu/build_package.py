#!/usr/bin/env python3
"""Build deterministic release package from clean compatibility sources.

Never deploys, never includes credentials/raw events/vendor ESCU SPL.
Run twice from clean inputs and compare hashes to prove reproducibility.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import io
import json
import re
import shutil
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEV = ROOT.parent.parent
STANDALONE = DEV / "standalone-auditd"
DIST = ROOT / "dist"
VERSION = "2.0.1"
DATE = "2026-12-29"
STAGE_NAME = f"Linux_Auditd_ESCompatibility_{VERSION}"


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


def copy_clean_ta(src: Path, dst: Path):
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(src)
        if not (rel.parts[0] in ("default", "metadata")):
            raise RuntimeError(f"Unexpected TA file: {rel}")
        q = dst / rel
        q.parent.mkdir(parents=True, exist_ok=True)
        q.write_bytes(p.read_bytes())


def load_decision() -> dict:
    # The archive embeds a fixed candidate qualification marker only; the
    # authoritative release decision is external in Dev/standalone-auditd/decision.json.
    # This prevents package bytes changing after the final qualification decision.
    return {
        "package_version": VERSION,
        "decision": "PACKAGE_CANDIDATE",
        "status": "Qualification candidate archive; see external Dev/standalone-auditd/decision.json for release decision",
        "failed_or_blocked_gates": [],
    }


def build():
    if DIST.exists():
        shutil.rmtree(DIST)
    stage = DIST / STAGE_NAME
    decision = load_decision()
    # 1. TA app
    copy_clean_ta(ROOT / "TA_ixe_compat", stage / "TA_ixe_compat")
    # 2. Model source (importable JSON) + optional acceleration config
    (stage / "model").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "Linux_Auditd_Compat.json", stage / "model" / "Linux_Auditd_Compat.json")
    (stage / "model" / "datamodels.conf.optional").write_text(
        "[Linux_Auditd_Compat]\n"
        "; Optional. Enable acceleration only after sizing and scheduler review.\n"
        "acceleration = false\n"
        "acceleration.earliest_time = -7d\n"
        "acceleration.cron_schedule = */5 * * * *\n"
        "acceleration.max_concurrent = 1\n"
        "acceleration.allow_old_summaries = false\n", encoding="utf-8")
    # 3. Separately mergeable macro override
    (stage / "ESCU").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "ESCU" / "local" / "macros.conf", stage / "ESCU" / "linux_auditd_local_macros.conf")
    # 4. fixed candidate metadata snapshot (sanitized; not external decision)
    (stage / "decision.json").write_text(json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # 5. installation guide & readme
    install_map = {
        "TA_ixe_compat/": "Extract to $SPLUNK_HOME/etc/apps/TA_ixe_compat/ (search head; preserve existing local/ if upgrading).",
        "model/Linux_Auditd_Compat.json": "Import as data model Linux_Auditd_Compat into the Search app, or place at $SPLUNK_HOME/etc/apps/search/local/data/models/Linux_Auditd_Compat.json; reload data models.",
        "model/datamodels.conf.optional": "Optional acceleration settings: merge [Linux_Auditd_Compat] into a local datamodels.conf only after sizing approval.",
        "ESCU/linux_auditd_local_macros.conf": "Merge the [linux_auditd] stanza into $SPLUNK_HOME/etc/apps/DA-ESS-ContentUpdate/local/macros.conf after backing it up; do not overwrite other stanzas.",
    }
    (stage / "INSTALL.md").write_text(f"""# Installation destinations — {STAGE_NAME} ({VERSION})

Status: {decision.get('decision', 'NOT READY')} — {decision.get('status', '')}

| Package path | Destination / action |
| --- | --- |
| `TA_ixe_compat/` | `{install_map['TA_ixe_compat/']}` |
| `model/Linux_Auditd_Compat.json` | {install_map['model/Linux_Auditd_Compat.json']} |
| `model/datamodels.conf.optional` | {install_map['model/datamodels.conf.optional']} |
| `ESCU/linux_auditd_local_macros.conf` | {install_map['ESCU/linux_auditd_local_macros.conf']} |

Back up `DA-ESS-ContentUpdate/local/macros.conf`, the existing model file and the TA directory before
staging. Do not enable ESCU saved searches or alert actions from this package. Roll back by restoring the
backups and reloading knowledge objects; see the source repository ROLLBACK.md and DEPLOYMENT.md.
""", encoding="utf-8")
    (stage / "README.md").write_text(f"""# Linux Auditd ESCU Compatibility release package

Version: {VERSION} ({DATE})
Decision: **{decision.get('decision', 'NOT READY')}**

Contents: `TA_ixe_compat/` (search-time extraction app), `model/Linux_Auditd_Compat.json`
(single-root Auditd model, 130 declared fields), `model/datamodels.conf.optional`,
`ESCU/linux_auditd_local_macros.conf` (separately mergeable macro override), `decision.json`,
`MANIFEST.json`, `SHA256SUMS`, `INSTALL.md`.

The package contains no credentials, host keys, raw events, private evidence, or vendor ESCU SPL.
See the source repository `PRODUCTION-QUALIFICATION.md`, `KNOWN-GAPS.md`, `RUNNER.md`, `DEPLOYMENT.md`,
`ROLLBACK.md`, `SIZING.md` and `RELEASE-NOTES.md` for qualification status and reproducible commands.
""", encoding="utf-8")
    # 6. manifest with hashes, version info and explicit destinations
    model = json.loads((stage / "model" / "Linux_Auditd_Compat.json").read_text(encoding="utf-8"))
    files = {}
    for p in sorted(stage.rglob("*")):
        if p.is_file() and p.name not in ("MANIFEST.json", "SHA256SUMS"):
            files[p.relative_to(stage).as_posix()] = file_sha(p)
    manifest = {
        "package": STAGE_NAME,
        "version": VERSION,
        "date_utc": DATE,
        "decision": decision.get("decision", "NOT READY"),
        "status": decision.get("status", "RELEASE CANDIDATE - NOT READY"),
        "failed_or_blocked_gates": decision.get("failed_or_blocked_gates", []),
        "install_map": install_map,
        "contents": files,
        "model": {"modelName": model.get("modelName"), "displayName": model.get("displayName"),
                  "objects": len(model.get("objects", [])), "fields": len(model["objects"][0]["fields"]),
                  "constraint": "; ".join(c.get("search", "") for c in model["objects"][0].get("constraints", []))},
        "ta": {"app": "TA_ixe_compat", "version": VERSION,
               "props_sha256": files.get("TA_ixe_compat/default/props.conf"),
               "transforms_sha256": files.get("TA_ixe_compat/default/transforms.conf")},
        "notes": [
            "Preserves published Linux_Auditd standalone model; no existing local configuration is modified by this tree.",
            "No credentials, host keys, raw events, private evidence, or vendor ESCU SPL are included.",
            "Merge ESCU/linux_auditd_local_macros.conf into DA-ESS-ContentUpdate/local/macros.conf after backup.",
            "Model includes msg, sig and enriched uppercase aliases plus a4-a8 required by ESCU field contract.",
            "Do not enable ESCU saved searches or alert actions; status reflects tested gates only.",
        ],
    }
    (stage / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # stage SHA256SUMS excluding itself
    sums = []
    for p in sorted(stage.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            sums.append(f"{file_sha(p)}  {p.relative_to(stage).as_posix()}")
    (stage / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    # 7. deterministic tarballs
    ta_tgz = DIST / f"TA_ixe_compat-{VERSION}.tgz"
    ta_meta = write_deterministic_tar(stage / "TA_ixe_compat", "TA_ixe_compat", ta_tgz)
    all_tgz = DIST / f"{STAGE_NAME}.tar.gz"
    all_meta = write_deterministic_tar(stage, STAGE_NAME, all_tgz)
    dist_sums = []
    for p in (ta_tgz, all_tgz, stage / "SHA256SUMS", stage / "MANIFEST.json"):
        dist_sums.append(f"{file_sha(p)}  {p.relative_to(DIST).as_posix()}")
    (DIST / "SHA256SUMS").write_text("\n".join(dist_sums) + "\n", encoding="utf-8")
    # 8. secret / sensitive / raw event scan over stage files
    forbidden = [re.compile(r"(?i)(password\s*=|passwd\s*=|secret\s*=|api[_-]?key\s*=|token\s*=)"),
                 re.compile(r"(?i)-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
                 re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
                 re.compile(r"SplunkServerDefault" + r"Cert"),
                 re.compile(r"type=(?:SYSCALL|EXECVE|PROCTITLE|PATH|CWD) msg=audit\([0-9]")]
    hits = []
    for p in sorted(stage.rglob("*")):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pat in forbidden:
            if pat.search(text):
                hits.append({"file": p.relative_to(stage).as_posix(), "pattern": pat.pattern})
    if hits:
        raise RuntimeError(f"Forbidden pattern found in package: {hits}")
    summary = {"stage": str(stage), "ta_tgz": ta_meta, "all_tgz": all_meta,
               "manifest_sha256": file_sha(stage / "MANIFEST.json"),
               "stage_sums_sha256": file_sha(stage / "SHA256SUMS"),
               "decision": decision.get("decision", "NOT READY"),
               "model_fields": len(model["objects"][0]["fields"]),
               "files": len(files), "secret_scan_hits": hits}
    (DIST / "build-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    print(json.dumps(build(), indent=2, sort_keys=True))
