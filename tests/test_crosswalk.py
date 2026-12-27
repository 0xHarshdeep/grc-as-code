"""Crosswalk integrity: referential, reciprocity, coverage and docs rendering."""
from __future__ import annotations

import re
from pathlib import Path

from engine.catalogue import load_catalogue, load_crosswalk

ROOT = Path(__file__).resolve().parent.parent
PREFIX_BY_KEY = {"iso": "ISO-", "soc2": "SOC2-", "dpdp": "DPDP-", "csf": "CSF-"}


def _row_ids(row: dict) -> list[str]:
    return [cid for key in ("iso", "soc2", "dpdp", "csf") for cid in row.get(key, [])]


def test_at_least_25_mappings_across_four_frameworks():
    rows = load_crosswalk()
    assert len(rows) >= 25
    keys_per_row = [
        {key for key in ("iso", "soc2", "dpdp", "csf") if row.get(key)}
        for row in rows
    ]
    assert all(len(keys) >= 2 for keys in keys_per_row)
    # All four frameworks appear somewhere in the matrix.
    assert set().union(*keys_per_row) == {"iso", "soc2", "dpdp", "csf"}
    assert len({row["id"] for row in rows}) == len(rows)


def test_row_ids_exist_and_match_columns():
    controls = {c.id for c in load_catalogue()}
    for row in load_crosswalk():
        assert row.get("rationale", "").strip(), row["id"]
        seen = []
        for key, prefix in PREFIX_BY_KEY.items():
            for cid in row.get(key, []):
                assert cid in controls, f"{row['id']}: unknown {cid}"
                assert cid.startswith(prefix), f"{row['id']}: {cid} in wrong column {key}"
                assert cid not in seen, f"{row['id']}: duplicate {cid}"
                seen.append(cid)
        assert len(seen) >= 2


def test_reciprocity_between_rows_and_control_crosswalk_lists():
    by_id = {c.id: c for c in load_catalogue()}
    for row in load_crosswalk():
        ids = _row_ids(row)
        for cid in ids:
            for other in ids:
                if other != cid:
                    assert other in by_id[cid].crosswalk, f"{cid} missing {other} from {row['id']}"
    # Conversely, every control crosswalk reference co-occurs in some row.
    row_sets = [set(_row_ids(r)) for r in load_crosswalk()]
    for c in load_catalogue():
        for other in c.crosswalk:
            assert any({c.id, other} <= rs for rs in row_sets), f"{c.id} -> {other} has no crosswalk row"


def test_dpdp_specific_obligations_are_mapped():
    """DPDP consent, notice, rights, breach, consent manager and children are covered."""
    controls = {c.id: c for c in load_catalogue()}
    rows = load_crosswalk()
    dpdp_in_rows = {cid for row in rows for cid in row.get("dpdp", [])}
    for cid in (
        "DPDP-01",  # notice
        "DPDP-02",  # consent
        "DPDP-03",  # data principal rights
        "DPDP-04",  # grievance redressal
        "DPDP-09",  # breach intimation
        "DPDP-10",  # consent manager readiness
        "DPDP-11",  # children's data
        "DPDP-15",  # significant fiduciary/audit/DPIA
    ):
        assert cid in controls
        assert cid in dpdp_in_rows, f"{cid} has no crosswalk row"
        assert controls[cid].crosswalk, f"{cid} has empty control crosswalk list"


def test_docs_crosswalk_is_generated_from_yaml():
    import sys

    sys.path.insert(0, str(ROOT / "scripts"))
    import render_crosswalk

    expected = render_crosswalk.render_markdown(load_catalogue(), load_crosswalk())
    doc = (ROOT / "docs" / "crosswalk.md").read_text(encoding="utf-8")
    assert doc == expected, "docs/crosswalk.md is stale; run python scripts/render_crosswalk.py --write"
    # Spot-check every mapping row id and every DPDP control appears.
    for row in load_crosswalk():
        assert row["id"] in doc
        for cid in _row_ids(row):
            assert cid in doc
    for c in load_catalogue():
        if c.framework == "DPDP:2023":
            assert c.id in doc
    assert "not legal advice" in doc.lower()
    assert not re.search(r"AKIA[0-9A-Z]{16}", doc)
