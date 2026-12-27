"""End-to-end evaluation on offline fixture profiles."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run_build(tmp_path: Path, profile: str) -> dict:
    date = "2026-12-27"
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "PY": sys.executable}
    # Build into isolated evidence/results/snapshots dirs is not supported by the
    # shell wrapper, so drive the modules directly with temp roots.
    out = tmp_path / f"{profile}-{date}.json"
    from scripts import demo_collect  # noqa: F401  (module import check only)

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json, sys\n"
                "from pathlib import Path\n"
                "from scripts.demo_collect import DEMO_SOURCES, FIXTURE_DIR\n"
                "from connectors.base import now_ist, sanitize\n"
                "import connectors.aws_iam, connectors.aws_s3, connectors.aws_cloudtrail, connectors.aws_guardduty, connectors.aws_config, connectors.github_org, connectors.github_repo, connectors.gws_admin\n"
                "from engine.runner import evaluate\n"
                "from engine.snapshot import write_snapshot\n"
                f"tmp = Path({str(tmp_path)!r})\n"
                f"profile = {profile!r}\n"
                "date = '2026-12-27'\n"
                "ev = tmp / 'evidence' / date\n"
                "ev.mkdir(parents=True, exist_ok=True)\n"
                "for source, template, cls in DEMO_SOURCES:\n"
                "    fname = template.format(profile=profile)\n"
                "    path = FIXTURE_DIR / profile / fname\n"
                "    if not path.exists():\n"
                "        path = FIXTURE_DIR / 'clean' / template.replace('_{profile}.json', '_clean.json')\n"
                "        if not path.exists():\n"
                "            path = FIXTURE_DIR / 'clean' / fname.replace(f'_{profile}.json', '_clean.json')\n"
                "    raw = json.loads(path.read_text())\n"
                "    doc = {'source': source, 'account_id': raw.get('account_id', 'fixture-account'), "
                "'region': raw.get('region', 'ap-south-1'), 'collected_at': now_ist(), 'api_version': 'fixture', "
                "'calls': raw.get('calls', []), 'is_fixture': True, 'fixture_profile': profile, "
                "'fixture_file': f'tests/fixtures/{profile}/{fname}', "
                "'fixture_note': 'SAMPLE FIXTURE DATA; not live evidence.', 'data': sanitize(raw.get('data', {}))}\n"
                "    (ev / f'{source}.json').write_text(json.dumps(doc, indent=2, sort_keys=True) + '\\n')\n"
                "res = tmp / 'results'\n"
                "doc = evaluate(date, tmp / 'evidence', res)\n"
                "write_snapshot(doc, tmp / 'snapshots')\n"
                "print(json.dumps(doc['summary']))\n"
            ),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_clean_profile_all_automated_checks_pass(tmp_path):
    s = _run_build(tmp_path, "clean")
    assert s["total"] == 112
    assert s["fail"] == 0
    assert s["partial"] == 0
    assert s["error"] == 0
    assert s["pass"] == 55
    assert s["na"] == 57
    assert s["score_pct"] == 100
    assert s["critical_fails"] == 0
    assert s["high_fails"] == 0


def test_demo_profile_shows_high_and_critical_gaps(tmp_path):
    s = _run_build(tmp_path, "demo")
    assert s["total"] == 112
    assert s["pass"] == 21
    assert s["partial"] == 4
    assert s["fail"] == 31
    assert s["na"] == 56
    assert s["error"] == 0
    assert s["score_pct"] == 36
    assert s["critical_fails"] == 5
    assert s["high_fails"] == 26
    assert s["fail"] > 0
