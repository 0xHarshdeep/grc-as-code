#!/usr/bin/env python3
"""Render docs/crosswalk.md from controls/crosswalk/crosswalk.yaml + catalogue.

Run `python scripts/render_crosswalk.py --write` to regenerate the committed
file (tests check it is current). The generated tables are the single source
of truth for the crosswalk matrix; do not hand-edit docs/crosswalk.md.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.catalogue import load_catalogue, load_crosswalk
from engine.models import Control

FW_ORDER = [
    ("iso", "ISO/IEC 27001:2022", "ISO27001:2022"),
    ("soc2", "SOC 2 TSC", "SOC2:TSC"),
    ("dpdp", "India DPDP Act 2023 / Rules", "DPDP:2023"),
    ("csf", "NIST CSF 2.0", "NIST:CSF2.0"),
]


def _cell(ids: list[str], index: dict[str, Control], col: str) -> str:
    if not ids:
        return "—"
    parts = []
    for cid in ids:
        c = index.get(cid)
        label = f"{c.ref} {c.title}" if c else cid
        parts.append(f"`{cid}` ({label})")
    return "<br>".join(parts)


def render_markdown(controls: list[Control], mappings: list[dict]) -> str:
    index = {c.id: c for c in controls}
    lines: list[str] = []
    lines.append("# Crosswalk matrix: ISO/IEC 27001:2022 ↔ SOC 2 ↔ DPDP Act 2023 ↔ NIST CSF 2.0")
    lines.append("")
    lines.append(
        "<!-- GENERATED FILE: edit controls/crosswalk/crosswalk.yaml and the control YAMLs, "
        "then run `python scripts/render_crosswalk.py --write`. -->"
    )
    lines.append("")
    lines.append(
        f"Generated from `controls/crosswalk/crosswalk.yaml` ({len(mappings)} mapping rows) and the "
        f"control catalogue ({len(controls)} controls). Each row is a *shared obligation*: one evidence "
        "artifact often shows compliance with three or four frameworks. Every control crosswalk list is "
        "reciprocal with these rows (checked by `scripts/validate_catalogue.py` and `tests/test_crosswalk.py`)."
    )
    lines.append("")
    lines.append(
        "> Readiness and gap assessment only. Not legal advice. DPDP references are readiness-oriented "
        "(the Act + Rules as applicable); verify the final Rules' commencement status on the official "
        "MeitY / DPDP portal before citing exact rule numbers."
    )
    lines.append("")
    lines.append("## Master mapping table")
    lines.append("")
    lines.append("| # | ISO/IEC 27001:2022 | SOC 2 TSC | India DPDP Act 2023 / Rules | NIST CSF 2.0 | Rationale (why the same evidence works) |")
    lines.append("|---:|---|---|---|---|---|")
    for i, row in enumerate(mappings, 1):
        cols = [_cell(row.get(key, []), index, key) for key, _, _ in FW_ORDER]
        rationale = str(row.get("rationale", "")).replace("|", "\\|")
        lines.append(f"| {row['id']} | {cols[0]} | {cols[1]} | {cols[2]} | {cols[3]} | {rationale} |")
    lines.append("")
    lines.append("## DPDP-specific obligations")
    lines.append("")
    lines.append(
        "DPDP obligations that do not map one-to-one to an ISO Annex A control are still represented "
        "as first-class controls and crosswalk rows so they are not lost behind an ISO-only matrix."
    )
    lines.append("")
    lines.append("| Control | DPDP ref | Obligation | Related controls (same row) | Note |")
    lines.append("|---|---|---|---|---|")
    dpdp_controls = [c for c in controls if c.framework == "DPDP:2023"]
    dpdp_rows: dict[str, dict] = {}
    for row in mappings:
        for cid in row.get("dpdp", []):
            dpdp_rows.setdefault(cid, row)
    for c in sorted(dpdp_controls, key=lambda x: x.id):
        row = dpdp_rows.get(c.id)
        if row:
            others = [
                x
                for key in ("iso", "soc2", "csf")
                for x in row.get(key, [])
            ]
            related = ", ".join(f"`{x}`" for x in others) if others else "—"
            note = f"Crosswalk {row['id']}: {row['rationale']}"
            ref = c.ref
            title = c.title
        else:
            related = "—"
            note = "Not in a crosswalk row (DPDP-only readiness control)."
            ref = c.ref
            title = c.title
        lines.append(f"| `{c.id}` | {ref} | {title} | {related} | {note} |")
    lines.append("")
    lines.append("## Framework coverage")
    lines.append("")
    lines.append("| Framework | Controls in catalogue | Controls appearing in a crosswalk row |")
    lines.append("|---|---:|---:|")
    for key, label, fw_name in FW_ORDER:
        total = sum(1 for c in controls if c.framework == fw_name)
        in_rows = {cid for row in mappings for cid in row.get(key, [])}
        lines.append(f"| {label} | {total} | {len(in_rows)} |")
    lines.append("")
    lines.append(
        "Crosswalk integrity is enforced by `scripts/validate_catalogue.py`: every id must exist, "
        "sit in the correct framework column, have a non-empty rationale, and be reciprocal with control "
        "`crosswalk` lists; at least 25 rows are required. `docs/crosswalk.md` is regenerated and compared "
        "in `tests/test_crosswalk.py`."
    )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Render docs/crosswalk.md from crosswalk.yaml")
    ap.add_argument("--write", action="store_true", help="Write docs/crosswalk.md in place")
    ap.add_argument("--out", default=str(ROOT / "docs" / "crosswalk.md"))
    args = ap.parse_args(argv)
    text = render_markdown(load_catalogue(), load_crosswalk())
    out = Path(args.out)
    if args.write:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
