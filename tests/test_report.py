"""Report generation: counts, gap fields, error treatment, secrets, determinism."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from engine.scoring import by_framework, by_theme, gap_register, summarize
from report.build_report import build_report

ROOT = Path(__file__).resolve().parent.parent


def _row(cid, framework, ref, status, severity="high", manual=False, reason="ok"):
    return {
        "control_id": cid,
        "framework": framework,
        "ref": ref,
        "theme": "Test theme",
        "title": f"Title for {cid}",
        "intent": "Intent sentence for the test control.",
        "status": status,
        "severity": severity,
        "owner": "Cloud Platform",
        "reason": reason,
        "details": {},
        "evidence_ref": "manual_evidence/" if manual else "evidence/raw/2026-12-27/aws_iam.json",
        "evidence_sha256": "" if manual else "a" * 64,
        "evidence_collected_at": "" if manual else "2026-12-27T02:31:07+05:30",
        "stale": False,
        "evidence_age_hours": None,
        "remediation": "Fix the thing and re-run the pipeline.",
        "checked_at": "2026-12-27T10:00:00+05:30",
        "check_name": None if manual else "aws_iam.users_mfa_enabled",
        "manual": manual,
        "crosswalk": ["ISO-A.5.17"],
        "is_fixture": True,
    }


def _results_doc(is_fixture=True):
    rows = [
        _row("ISO-A.5.17", "ISO27001:2022", "A.5.17", "pass", "critical"),
        _row(
            "ISO-A.5.18",
            "ISO27001:2022",
            "A.5.18",
            "fail",
            "high",
            reason="secret leak AKIA" + "ABCDEFGHIJKLMNOP" + " exposed",
        ),
        _row("SOC2-CC6.1", "SOC2:TSC", "CC6.1", "partial", "medium", reason="stale evidence"),
        _row("DPDP-10", "DPDP:2023", "Sec. 6 & Rules", "na", "medium", manual=True, reason="manual evidence required"),
        _row("CSF-PR.AA-03", "NIST:CSF2.0", "PR.AA-03", "error", "high", reason="evidence source missing"),
    ]
    return {
        "run_id": "2026-12-27T10:00:00+05:30",
        "snapshot_date": "2026-12-27",
        "evidence_hashes": {},
        "evidence_collected_at": {},
        "is_fixture_run": is_fixture,
        "summary": summarize(rows),
        "by_framework": by_framework(rows),
        "scorecards": by_theme(rows),
        "gap_register": gap_register(rows),
        "results": rows,
    }


def _build(tmp_path, doc, date="2026-12-27"):
    res = tmp_path / "results"
    res.mkdir(parents=True, exist_ok=True)
    (res / f"{date}.json").write_text(json.dumps(doc), encoding="utf-8")
    return build_report(
        date,
        results_dir=res,
        snapshots_dir=tmp_path / "snapshots",
        out_root=tmp_path / "report",
        evidence_root=tmp_path / "evidence",
    )


def test_report_counts_match_summary(tmp_path):
    doc = _results_doc()
    html = _build(tmp_path, doc).read_text(encoding="utf-8")
    s = doc["summary"]
    assert f"{s['pass']} of {s['applicable']} applicable controls are passing" in html
    assert f"{s['score_pct']}% weighted" in html
    # Matrix row count equals evaluated controls (badges also appear in the gap register).
    assert html.count('<tr id="control-') == len(doc["results"])
    assert f"<div class=\"n\">{s['fail']}</div><div class=\"l\">Fail</div>" in html


def test_every_gap_has_owner_remediation_evidence_ref(tmp_path):
    doc = _results_doc()
    html = _build(tmp_path, doc).read_text(encoding="utf-8")
    assert doc["gap_register"]
    for g in doc["gap_register"]:
        assert g["owner"]
        assert g["remediation"]
        assert g["evidence_ref"]
        assert g["title"] in html
        assert g["remediation"] in html


def test_error_never_renders_as_pass(tmp_path):
    doc = _results_doc()
    html = _build(tmp_path, doc).read_text(encoding="utf-8")
    # Slice the matrix row for the error control.
    marker = 'id="control-csf-pr-aa-03"'
    start = html.index(marker)
    row_html = html[start : html.index("</tr>", start)]
    assert "Error" in row_html
    assert "Pass" not in row_html
    assert 'badge-error' in row_html
    assert 'badge-pass' not in row_html


def test_report_contains_no_secret_like_string(tmp_path):
    doc = _results_doc()
    html = _build(tmp_path, doc).read_text(encoding="utf-8")
    assert "AKIA" not in html
    assert not re.search(r"AKIA[0-9A-Z]{16}", html)
    assert "[REDACTED_AWS_KEY]" in html


def test_fixture_banner_and_disclaimer(tmp_path):
    doc = _results_doc(is_fixture=True)
    html = _build(tmp_path, doc).read_text(encoding="utf-8")
    assert "FIXTURE DATA" in html
    assert "not live evidence" in html.lower()
    assert "Not an audit, certification or legal advice" in html
    assert "no live account was connected" in html

    live = _results_doc(is_fixture=False)
    html_live = _build(tmp_path / "live", live).read_text(encoding="utf-8")
    assert "FIXTURE DATA" not in html_live


def test_report_is_deterministic(tmp_path):
    doc = _results_doc()
    a = _build(tmp_path / "a", doc).read_text(encoding="utf-8")
    b = _build(tmp_path / "b", doc).read_text(encoding="utf-8")
    assert a == b


def test_report_is_self_contained(tmp_path):
    doc = _results_doc()
    html = _build(tmp_path, doc).read_text(encoding="utf-8")
    # CSS inline, no external script/style/font fetches.
    assert "<style>" in html
    assert "<script" not in html.lower()
    assert not re.search(r'<link[^>]+href="http', html)
    assert "http://" not in html and "https://" not in html


def test_report_includes_trend_only_with_two_snapshots(tmp_path):
    doc = _results_doc()
    res = tmp_path / "results"
    res.mkdir()
    (res / "2026-12-27.json").write_text(json.dumps(doc), encoding="utf-8")
    snaps = tmp_path / "snapshots"
    snaps.mkdir()
    prev = {
        "snapshot_date": "2026-12-26",
        "summary": {"total": 5, "pass": 1, "partial": 0, "fail": 3, "na": 1, "error": 0, "applicable": 4, "score_pct": 20, "critical_fails": 1},
        "controls": [{"control_id": "ISO-A.5.17", "status": "pass", "severity": "critical"}],
    }
    snaps.joinpath("2026-12-26.json").write_text(json.dumps(prev), encoding="utf-8")
    out = build_report(
        "2026-12-27",
        results_dir=res,
        snapshots_dir=snaps,
        out_root=tmp_path / "report",
        evidence_root=tmp_path / "evidence",
    )
    html = out.read_text(encoding="utf-8")
    assert "2026-12-26" in html
    assert "<svg" in html
    assert "What changed since the previous snapshot" in html
    # Diff json file exists for the committed-repo flow.
    repo_html = (ROOT / "report" / "out" / "2026-12-27" / "index.html")
    if repo_html.exists():
        assert "FIXTURE DATA" in repo_html.read_text(encoding="utf-8")


def test_report_cli_rejects_missing_results(capsys, tmp_path):
    import sys

    sys.path.insert(0, str(ROOT))
    from report import build_report as br

    rc = br.main(["--date", "1999-01-01", "--results-dir", str(tmp_path), "--out-root", str(tmp_path / "out")])
    assert rc == 1
    assert "report error" in capsys.readouterr().err
