"""Catalogue structure, schema and integrity tests."""
from __future__ import annotations

from collections import Counter

import pytest

from engine.catalogue import (
    CatalogueError,
    count_by_framework,
    load_catalogue,
    load_crosswalk,
)
from engine.models import FRAMEWORKS


def test_catalogue_counts():
    controls = load_catalogue()
    assert len(controls) == 112
    counts = count_by_framework(controls)
    assert counts == {
        "ISO27001:2022": 55,
        "SOC2:TSC": 25,
        "DPDP:2023": 15,
        "NIST:CSF2.0": 17,
    }
    assert set(counts) == set(FRAMEWORKS)


def test_automated_vs_manual_split():
    controls = load_catalogue()
    manual = [c for c in controls if c.manual]
    automated = [c for c in controls if not c.manual]
    assert len(manual) == 56
    assert len(automated) == 56
    assert all(c.check is None for c in manual)
    assert all(c.check for c in automated)


def test_ids_unique_and_well_formed():
    controls = load_catalogue()
    ids = [c.id for c in controls]
    assert len(ids) == len(set(ids))
    for c in controls:
        assert c.id.startswith({"ISO27001:2022": "ISO-", "SOC2:TSC": "SOC2-", "DPDP:2023": "DPDP-", "NIST:CSF2.0": "CSF-"}[c.framework])
        assert c.remediation.strip()
        assert c.owner.strip()
        assert c.theme.strip()
        assert c.severity in ("critical", "high", "medium", "low")


def test_every_automated_check_is_registered():
    import checks  # noqa: F401
    from checks.registry import REGISTRY

    controls = load_catalogue()
    for c in controls:
        if not c.manual:
            assert c.check in REGISTRY, c.id


def test_core_themes_have_expected_severities():
    controls = {c.id: c for c in load_catalogue()}
    # A small sanity set that keeps the demo "party trick" meaningful.
    assert controls["ISO-A.5.17"].severity == "critical"
    assert controls["ISO-A.8.24"].severity == "critical"
    assert controls["SOC2-CC6.1"].severity == "critical"


def test_bad_control_is_rejected(tmp_path, monkeypatch):
    from engine import catalogue as cat_mod

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "controls:\n- id: ISO-A.9.1\n  framework: ISO27001:2022\n  ref: A.9.1\n  title: t\n"
        "  intent: i\n  theme: x\n  severity: high\n  owner: o\n  check: null\n"
        "  manual: true\n  evidence_source: manual\n  remediation: r\n"
        "  version_added: '2026-01-01'\n  last_reviewed: '2026-01-01'\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cat_mod, "iter_control_files", lambda: [bad])
    with pytest.raises(CatalogueError):
        cat_mod.load_catalogue(check_registry=False)


def test_validate_catalogue_cli_output(capsys, monkeypatch):
    import sys

    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent / "scripts"))
    import validate_catalogue as vc

    monkeypatch.setattr(sys, "argv", ["validate_catalogue.py"])
    assert vc.main() == 0
    assert "OK: 112 controls" in capsys.readouterr().out


def test_validate_crosswalk_rejects_dangling_id():
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import validate_catalogue as vc

    controls = load_catalogue()
    bad = [{"id": "M99", "iso": ["ISO-A.5.1"], "soc2": ["SOC2-NOPE"], "dpdp": [], "csf": [], "rationale": "x"}]
    errors = vc.validate_crosswalk(controls, bad)
    assert any("unknown control SOC2-NOPE" in e for e in errors)
