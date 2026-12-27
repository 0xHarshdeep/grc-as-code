#!/usr/bin/env python3
"""Validate the YAML control catalogue and crosswalk integrity."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import checks  # noqa: F401  (populates the check registry)
from engine.catalogue import load_catalogue, load_crosswalk, count_by_framework, CatalogueError


def validate_crosswalk(controls, mappings) -> list[str]:
    errors = []
    ids = {c.id for c in controls}
    for row in mappings:
        seen_fw = []
        for key in ("iso", "soc2", "dpdp", "csf"):
            seen_fw.append(key)
            for cid in row.get(key, []):
                if cid not in ids:
                    errors.append(f"{row.get('id')}: unknown control {cid}")
                elif not cid.startswith({"iso": "ISO-", "soc2": "SOC2-", "dpdp": "DPDP-", "csf": "CSF-"}[key]):
                    errors.append(f"{row.get('id')}: {cid} in wrong framework column {key}")
        if not row.get("rationale"):
            errors.append(f"{row.get('id')}: missing rationale")
        # reciprocity: every control in a row references the other ids in that row
        row_ids = [cid for key in ("iso", "soc2", "dpdp", "csf") for cid in row.get(key, [])]
        if len(row_ids) < 2:
            errors.append(f"{row.get('id')}: fewer than two frameworks mapped")
        for cid in row_ids:
            ctl = next((c for c in controls if c.id == cid), None)
            if ctl is None:
                continue
            for other in row_ids:
                if other != cid and other not in ctl.crosswalk:
                    errors.append(f"reciprocity: {cid} crosswalk missing {other} from row {row.get('id')}")
    if len(mappings) < 25:
        errors.append(f"crosswalk has {len(mappings)} rows; need at least 25")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", action="store_true", help="print counts")
    args = ap.parse_args()

    try:
        controls = load_catalogue()
    except CatalogueError as exc:
        print(f"CATALOGUE ERROR: {exc}", file=sys.stderr)
        return 1
    mappings = load_crosswalk()
    errors = validate_crosswalk(controls, mappings)
    if errors:
        for e in errors:
            print(f"CROSSWALK ERROR: {e}", file=sys.stderr)
        return 1

    counts = count_by_framework(controls)
    manual = sum(1 for c in controls if c.manual)
    automated = len(controls) - manual
    if args.count:
        print(
            f"{len(controls)} controls (ISO {counts['ISO27001:2022']} · SOC 2 {counts['SOC2:TSC']} · "
            f"DPDP {counts['DPDP:2023']} · CSF {counts['NIST:CSF2.0']})"
        )
        print(f"{automated} automated · {manual} manual-evidence")
        print(f"{len(mappings)} crosswalk mappings across 4 frameworks")
    else:
        print(f"OK: {len(controls)} controls, {len(mappings)} crosswalk mappings, schema + semantics valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
