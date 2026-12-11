"""Evidence bundles: export a run's findings with their evidence, and check a bundle offline.

Layout::

    bundle/
      manifest.json        format, run id, created, sha256 of every other file
      findings.json        findings (with fingerprints)
      evidence/<sha256>    bound response bodies, named by their hash

``verify_bundle`` needs nothing but the bundle: it re-hashes every file, re-validates every
finding and re-checks every quote of verified findings against the bodies in the bundle.
"""

from __future__ import annotations

import json
import shutil
import time
from collections.abc import Iterable
from pathlib import Path

from pydantic import ValidationError

from redloom.evidence.findings import (
    VERIFIED_STATES,
    Finding,
    FindingsLedger,
    evidence_version,
    quote_problems,
)
from redloom.evidence.store import EvidenceStore, sha256_hex
from redloom.hygiene import contains_secret

FORMAT = "redloom-evidence-bundle/1"


class ExportRefused(Exception):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def export_bundle(
    run_dir: Path, out_dir: Path | None = None, *, secrets: Iterable[str] = ()
) -> Path:
    """Write a bundle. Refuses if a verified finding no longer verifies (it is downgraded to
    candidate in the ledger first) or if a provider key would end up in the bundle."""
    run_dir = Path(run_dir)
    ledger = FindingsLedger(run_dir)
    downgraded = ledger.revalidate()
    if downgraded:
        raise ExportRefused(
            [
                f"{fid} no longer verifies and is now 'candidate': {'; '.join(p)}"
                for fid, p in downgraded
            ]
        )
    findings = ledger.load()
    out = Path(out_dir) if out_dir else run_dir / "exports" / time.strftime("bundle-%Y%m%d-%H%M%S")
    if out.exists():
        raise ExportRefused([f"output directory already exists: {out}"])
    secrets = tuple(secrets)
    try:
        (out / "evidence").mkdir(parents=True)
        files: dict[str, str] = {}
        for digest in sorted({r.sha256 for f in findings for r in f.refs}):
            data = ledger.evidence.get(digest)
            (out / "evidence" / digest).write_bytes(data)
            files[f"evidence/{digest}"] = digest
        payload = [f.model_dump(mode="json") | {"fingerprint": f.fingerprint} for f in findings]
        text = json.dumps(payload, indent=2).encode()
        (out / "findings.json").write_bytes(text)
        files["findings.json"] = sha256_hex(text)
        manifest = {
            "format": FORMAT,
            "run_id": run_dir.name,
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "files": files,
        }
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        leaked = [
            p.relative_to(out).as_posix()
            for p in out.rglob("*")
            if p.is_file() and contains_secret(p.read_bytes(), secrets)
        ]
        if leaked:
            raise ExportRefused([f"provider key found in {', '.join(leaked)}; bundle not written"])
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return out


def verify_bundle(bundle: Path) -> tuple[list[str], int]:
    """Offline check. Returns (problems, number of findings checked)."""
    bundle = Path(bundle)
    problems: list[str] = []
    try:
        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"manifest.json unreadable: {exc}"], 0
    if manifest.get("format") != FORMAT:
        problems.append(f"unknown bundle format {manifest.get('format')!r}")
    listed: dict[str, str] = manifest.get("files", {})
    present = {
        p.relative_to(bundle).as_posix()
        for p in bundle.rglob("*")
        if p.is_file() and p.name != "manifest.json"
    }
    for extra in sorted(present - set(listed)):
        problems.append(f"file not in manifest: {extra}")
    for rel, digest in sorted(listed.items()):
        path = bundle / rel
        if rel not in present:
            problems.append(f"missing file: {rel}")
        elif sha256_hex(path.read_bytes()) != digest:
            problems.append(f"hash mismatch: {rel}")
        elif rel.startswith("evidence/") and rel != f"evidence/{digest}":
            problems.append(f"evidence file not named by its hash: {rel}")
    try:
        raw = json.loads((bundle / "findings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [*problems, f"findings.json unreadable: {exc}"], 0
    evidence = EvidenceStore(bundle / "evidence", flat=True)
    for item in raw:
        fid = item.get("id", "?")
        stated = item.pop("fingerprint", None)
        try:
            finding = Finding.model_validate(item)
        except ValidationError as exc:
            problems.append(f"{fid}: invalid: {exc.errors()[0]['msg']}")
            continue
        if stated != finding.fingerprint:
            problems.append(f"{fid}: fingerprint does not match its fields")
        if finding.status in VERIFIED_STATES:
            if finding.evidence_version != evidence_version(finding):
                problems.append(f"{fid}: evidence version mismatch")
            problems += [f"{fid}: {p}" for p in quote_problems(finding, evidence)]
    return problems, len(raw)
