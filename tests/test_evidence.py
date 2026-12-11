"""Evidence store, findings rules, fingerprints, CVSS vectors, export bundles. No network."""

from __future__ import annotations

import gzip
import json
import zlib
from pathlib import Path

import pytest
from pydantic import ValidationError

from redloom.cli import EXIT_BLOCKED, EXIT_OK, EXIT_REFUSED, main
from redloom.evidence.bundle import ExportRefused, export_bundle, verify_bundle
from redloom.evidence.cvss import score, validate_vector
from redloom.evidence.findings import (
    EvidenceQuote,
    Finding,
    FindingsLedger,
    ProofLevel,
    TrafficRef,
    VerificationError,
    bind_flow,
    fingerprint,
)
from redloom.evidence.store import EvidenceError, EvidenceStore, decode_content
from redloom.proxy.store import FlowStore

KEY = "sk-ant-test-evidence-0123456789"  # synthetic value, not a real key
VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
SECRET_ROW = '{"id": 7, "email": "victim@users.test", "role": "admin"}'


# --------------------------------------------------------------------------- store


def test_store_is_content_addressed_deduplicated_and_tamper_evident(tmp_path: Path):
    store = EvidenceStore(tmp_path)
    one, two = store.put(b"body"), store.put(b"body")
    assert one == two and len(list((tmp_path / "sha256").iterdir())) == 1
    assert store.get(one) == b"body"
    (tmp_path / "sha256" / one).write_bytes(b"edited")
    with pytest.raises(EvidenceError, match="altered"):
        store.get(one)
    with pytest.raises(EvidenceError, match="missing"):
        store.get("0" * 64)
    with pytest.raises(EvidenceError, match="invalid"):
        store.get("../../etc/passwd")


def test_content_decoding():
    text = b"hello world"
    assert decode_content(gzip.compress(text), "gzip") == text
    assert decode_content(zlib.compress(text), "deflate") == text
    raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    assert decode_content(raw.compress(text) + raw.flush(), "deflate") == text
    assert decode_content(text, None) == text
    with pytest.raises(EvidenceError, match="unsupported"):
        decode_content(text, "br")
    with pytest.raises(EvidenceError, match="cannot decode"):
        decode_content(b"not gzip", "gzip")


# --------------------------------------------------------------------------- CVSS


def test_cvss_vector_validation():
    assert validate_vector(VECTOR) == VECTOR
    assert validate_vector(VECTOR + "/E:A/CR:H/U:Amber") and score(VECTOR) is None
    bad = {
        VECTOR.replace("CVSS:4.0", "CVSS:3.1"): "must start",
        VECTOR.replace("/SA:N", ""): "missing base metrics: SA",
        VECTOR.replace("AV:N", "AV:Q"): "not allowed",
        VECTOR + "/AV:N": "twice",
        VECTOR + "/U:Red/E:A": "out of order",
        VECTOR + "/XX:1": "unknown",
    }
    for vector, why in bad.items():
        with pytest.raises(ValueError, match=why):
            validate_vector(vector)


# --------------------------------------------------------------------------- fingerprint


def test_fingerprint_normalises_and_needs_every_part():
    a = fingerprint("SQL Injection", "https://App.test:443/", "GET /api/users/123?x=1", "id")
    b = fingerprint("sql-injection", "https://app.test", "get /api/users/456/", " ID ")
    assert a == b and len(a) == 64
    assert a != fingerprint("sql-injection", "https://app.test", "GET /api/users/1", "name")
    assert a != fingerprint("sql-injection", "https://app.test", "POST /api/users/1", "id")
    u1 = "GET /o/0b8e9f2a-1c3d-4e5f-8a9b-0c1d2e3f4a5b"
    u2 = "GET /o/11111111-2222-4333-8444-555555555555"
    assert fingerprint("idor", "a.test", u1, "-") == fingerprint("idor", "a.test", u2, "-")
    for missing in (None, " "):
        assert fingerprint(missing, "a.test", "/x", "id") is None
        assert fingerprint("xss", "a.test", "/x", missing) is None


# --------------------------------------------------------------------------- findings


@pytest.fixture
def run(tmp_path: Path):
    """A run dir with flows.db holding a few recorded responses."""
    run_dir = tmp_path / "runs" / "r1"
    flows = FlowStore(run_dir / "flows.db")

    def record(body: bytes, headers=(), status=200, blocked=0):
        return flows.insert(
            kind="http",
            method="GET",
            url="http://app.test/api/users/7",
            host="app.test",
            port=80,
            status=None if blocked else status,
            blocked=blocked,
            response_headers=list(headers),
            response_body=body,
        )

    ids = {
        "baseline": record(b'{"error": "forbidden"}', status=403),
        "proof": record(
            gzip.compress(f"<pre>\n  {SECRET_ROW}\n</pre>".encode()),
            [("Content-Encoding", "gzip"), ("Content-Type", "application/json")],
        ),
        "brotli": record(b"\x8b\x05\x80hello", [("Content-Encoding", "br")]),
        "blocked": record(b"", blocked=1),
    }
    ledger = FindingsLedger(run_dir)
    yield run_dir, flows, ledger, ids
    flows.close()


def idor(ledger, flows, ids, *, level=3, quote=SECRET_ROW, proof="proof"):
    refs = [
        bind_flow(flows, ledger.evidence, ids["baseline"], "baseline"),
        bind_flow(flows, ledger.evidence, ids[proof], "proof"),
    ]
    return ledger.add(
        bug_class="IDOR",
        title="User records readable across accounts",
        asset="http://app.test",
        endpoint="GET /api/users/7",
        parameter="-",
        proof_level=level,
        cvss_vector=VECTOR,
        status="candidate",
        refs=refs,
        quotes=[EvidenceQuote(flow_id=ids[proof], text=quote)],
    )


def test_verified_requires_level_3_proof_ref_and_verbatim_quotes(run):
    _, flows, ledger, ids = run
    finding = idor(ledger, flows, ids)
    assert finding.id == "F-0001" and finding.fingerprint
    verified = ledger.verify(finding.id)  # quote matches after gunzip + whitespace folding
    assert verified.status == "verified" and verified.evidence_version

    low = idor(ledger, flows, ids, level=2)
    with pytest.raises(VerificationError, match="proof level 2 < 3"):
        ledger.verify(low.id)
    absent = idor(ledger, flows, ids, quote='"role": "superuser"')
    with pytest.raises(VerificationError, match="quote not found"):
        ledger.verify(absent.id)


def test_unreadable_body_fails_closed(run):
    _, flows, ledger, ids = run
    finding = idor(ledger, flows, ids, proof="brotli", quote="hello")
    with pytest.raises(VerificationError, match="unsupported content-encoding"):
        ledger.verify(finding.id)
    finding = idor(ledger, flows, ids)
    ref = finding.refs[1]
    (ledger.evidence.root / "sha256" / ref.sha256).unlink()
    with pytest.raises(VerificationError, match="missing"):
        ledger.verify(finding.id)


def test_model_refuses_verified_status_without_proof():
    ref = TrafficRef(flow_id=1, role="supporting", sha256="a" * 64)
    base = {
        "id": "F-0001",
        "bug_class": "xss",
        "title": "t",
        "asset": "a.test",
        "endpoint": "/x",
        "refs": [ref],
        "quotes": [EvidenceQuote(flow_id=1, text="alert(1)")],
        "evidence_version": "0" * 64,
    }
    with pytest.raises(ValidationError, match="not allowed"):
        Finding(**base, status="verified", proof_level=ProofLevel.CRITICAL_IMPACT)
    with pytest.raises(ValidationError, match="not a bound ref"):
        Finding(**base | {"quotes": [EvidenceQuote(flow_id=2, text="alert(1)")]})
    with pytest.raises(ValidationError, match="at least 4"):
        EvidenceQuote(flow_id=1, text="  a ")
    with pytest.raises(ValidationError, match="CVSS"):
        Finding(**base, cvss_vector="CVSS:3.1/AV:N")


def test_ledger_refuses_shortcuts_to_verified(run):
    _, flows, ledger, ids = run
    finding = idor(ledger, flows, ids)
    with pytest.raises(ValueError, match="verify"):
        ledger.update(finding.id, status="verified")
    with pytest.raises(ValueError, match="start as"):
        ledger.add(bug_class="x", title="t", asset="a", endpoint="/", status="verified")
    with pytest.raises(ValueError, match="no response"):
        bind_flow(flows, ledger.evidence, ids["blocked"], "proof")


def test_changing_bound_evidence_drops_back_to_candidate(run):
    _, flows, ledger, ids = run
    finding = ledger.verify(idor(ledger, flows, ids).id)
    same = ledger.update(finding.id, title="Better title")  # not evidence: stays verified
    assert same.status == "verified"
    changed = ledger.update(finding.id, quotes=[EvidenceQuote(flow_id=ids["proof"], text="admin")])
    assert changed.status == "candidate" and "changed" in changed.invalidated


def test_altered_evidence_file_is_caught_on_revalidate_and_export(run):
    run_dir, flows, ledger, ids = run
    finding = ledger.verify(idor(ledger, flows, ids).id)
    path = ledger.evidence.root / "sha256" / finding.refs[1].sha256
    path.write_bytes(gzip.compress(b"nothing to see"))
    with pytest.raises(ExportRefused, match="no longer verifies"):
        export_bundle(run_dir)
    assert ledger.get(finding.id).status == "candidate"
    assert not (run_dir / "exports").exists()


# --------------------------------------------------------------------------- bundles


def test_export_and_offline_verify(run, tmp_path: Path):
    run_dir, flows, ledger, ids = run
    ledger.verify(idor(ledger, flows, ids).id)
    idor(ledger, flows, ids, level=1)  # a lead-level candidate travels along unverified
    bundle = export_bundle(run_dir, tmp_path / "bundle")
    problems, count = verify_bundle(bundle)
    assert problems == [] and count == 2
    data = json.loads((bundle / "findings.json").read_text())
    assert data[0]["fingerprint"] == data[1]["fingerprint"]  # same bug: dedupe candidate


def _rewrite(bundle: Path, rel: str, data: bytes, *, fix_manifest: bool) -> None:
    (bundle / rel).write_bytes(data)
    if fix_manifest:
        import hashlib

        manifest = json.loads((bundle / "manifest.json").read_text())
        manifest["files"][rel] = hashlib.sha256(data).hexdigest()
        (bundle / "manifest.json").write_text(json.dumps(manifest))


@pytest.mark.parametrize("fix_manifest", [False, True])
def test_tampered_bundle_fails_verification(run, tmp_path: Path, fix_manifest: bool):
    run_dir, flows, ledger, ids = run
    finding = ledger.verify(idor(ledger, flows, ids).id)
    bundle = export_bundle(run_dir, tmp_path / "b")
    findings = json.loads((bundle / "findings.json").read_text())
    findings[0]["quotes"][0]["text"] = '"role": "root"'
    _rewrite(bundle, "findings.json", json.dumps(findings).encode(), fix_manifest=fix_manifest)
    problems, _ = verify_bundle(bundle)
    assert problems, "edited quote must not verify"
    rel = f"evidence/{finding.refs[1].sha256}"
    _rewrite(bundle, rel, gzip.compress(b"other"), fix_manifest=fix_manifest)
    (bundle / "evidence" / "extra").write_bytes(b"x")
    problems, _ = verify_bundle(bundle)
    assert any("not in manifest" in p for p in problems)
    assert any(("mismatch" in p) or ("not named by its hash" in p) for p in problems)


def test_export_refuses_when_a_provider_key_would_leak(tmp_path: Path):
    run_dir = tmp_path / "r2"
    flows = FlowStore(run_dir / "flows.db")  # e.g. recorded before redaction existed
    fid = flows.insert(
        kind="http",
        method="GET",
        url="http://app.test/k",
        status=200,
        response_headers=[],
        response_body=f"debug: key={KEY} {SECRET_ROW}".encode(),
    )
    ledger = FindingsLedger(run_dir)
    ref = bind_flow(flows, ledger.evidence, fid, "proof")
    flows.close()
    f = ledger.add(
        bug_class="info-disclosure",
        title="Debug page",
        asset="http://app.test",
        endpoint="/k",
        parameter="-",
        proof_level=3,
        refs=[ref],
        quotes=[EvidenceQuote(flow_id=fid, text=SECRET_ROW)],
    )
    ledger.verify(f.id)
    with pytest.raises(ExportRefused, match="provider key"):
        export_bundle(run_dir, tmp_path / "out", secrets=[KEY])
    assert not (tmp_path / "out").exists()


def test_cli_findings_and_evidence_commands(run, tmp_path: Path, capsys):
    run_dir, flows, ledger, ids = run
    ledger.verify(idor(ledger, flows, ids).id)
    assert main(["findings", "list", "--run-dir", str(run_dir)]) == EXIT_OK
    assert "F-0001  verified  level=3" in capsys.readouterr().out
    out = tmp_path / "bundle"
    assert main(["findings", "export", "--run-dir", str(run_dir), "--out", str(out)]) == EXIT_OK
    assert main(["evidence", "verify", str(out)]) == EXIT_OK
    assert "OK" in capsys.readouterr().out
    (out / "findings.json").write_text("[]")
    assert main(["evidence", "verify", str(out)]) == EXIT_BLOCKED
    assert main(["findings", "export", "--run-dir", str(run_dir), "--out", str(out)]) == (
        EXIT_REFUSED
    )
