"""Load and validate the YAML control catalogue.

The JSON Schema catches structure errors; this module adds the semantic rules a
schema cannot express: unique IDs, crosswalk targets exist, check references
are registered, manual controls do not carry a check, and no ISO 27001:2013
clause numbers leak in (framework drift guard).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

import yaml

from .models import Control, FRAMEWORKS, SEVERITIES

ROOT = Path(__file__).resolve().parent.parent
CONTROLS_DIR = ROOT / "controls"
SCHEMA_PATH = CONTROLS_DIR / "schema" / "control.schema.json"

# ISO 27001:2013 clauses that no longer exist in the 2022 Annex A numbering.
# A.5-A.8 exist in 2022; A.9 and A.12-A.18 are 2013-only clause ranges.
_OLD_ISO_CLAUSE = re.compile(r"^A\.(9|12|13|14|15|16|17|18)\b")


class CatalogueError(ValueError):
    pass


def _load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def iter_control_files() -> list[Path]:
    files = []
    for path in sorted(CONTROLS_DIR.rglob("*.yaml")):
        if path.name == "crosswalk.yaml":
            continue
        files.append(path)
    return files


def load_catalogue(validate: bool = True, check_registry: bool = True) -> list[Control]:
    import jsonschema

    schema = _load_schema()
    controls: list[Control] = []
    seen: dict[str, str] = {}

    for path in iter_control_files():
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:
            continue
        try:
            jsonschema.validate(raw, schema)
        except jsonschema.ValidationError as exc:
            raise CatalogueError(f"{path}: schema validation failed: {exc.message}") from exc

        for item in raw.get("controls", []):
            ctl = Control.from_dict(item)
            if ctl.framework not in FRAMEWORKS:
                raise CatalogueError(f"{path}: unknown framework {ctl.framework}")
            if ctl.severity not in SEVERITIES:
                raise CatalogueError(f"{path}: unknown severity {ctl.severity}")
            if ctl.id in seen:
                raise CatalogueError(f"duplicate control id {ctl.id} in {path} and {seen[ctl.id]}")
            seen[ctl.id] = str(path)
            if _OLD_ISO_CLAUSE.match(ctl.ref) or ctl.ref.startswith("A.12.") or ctl.ref.startswith("A.9."):
                raise CatalogueError(f"{ctl.id}: ISO 27001:2013 clause reference {ctl.ref}")
            if ctl.manual and ctl.check:
                raise CatalogueError(f"{ctl.id}: manual control must not declare a check")
            if not ctl.manual and not ctl.check:
                raise CatalogueError(f"{ctl.id}: automated control requires a check name")
            controls.append(ctl)

    if not controls:
        raise CatalogueError("no controls loaded")

    # Crosswalk references inside controls must point to existing controls.
    ids = set(seen)
    for ctl in controls:
        missing = [c for c in ctl.crosswalk if c not in ids]
        if missing:
            raise CatalogueError(f"{ctl.id}: crosswalk references unknown ids {missing}")

    if check_registry:
        from checks.registry import REGISTRY  # imported lazily to avoid cycles

        for ctl in controls:
            if ctl.check and ctl.check not in REGISTRY:
                raise CatalogueError(f"{ctl.id}: check {ctl.check!r} is not registered")

    return controls


def load_crosswalk() -> list[dict]:
    path = CONTROLS_DIR / "crosswalk" / "crosswalk.yaml"
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return raw.get("mappings", [])


def control_index(controls: Iterable[Control]) -> dict[str, Control]:
    return {c.id: c for c in controls}


def count_by_framework(controls: Iterable[Control]) -> dict[str, int]:
    counts = {f: 0 for f in FRAMEWORKS}
    for c in controls:
        counts[c.framework] += 1
    return counts
