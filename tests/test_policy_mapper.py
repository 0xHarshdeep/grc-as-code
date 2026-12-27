"""Policy mapper: chunking, dry-run CLI, prompt rendering, hallucination guards."""
from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

from engine.catalogue import load_catalogue
from policy_mapper.chunker import chunk_file, chunk_text, estimate_tokens, extract_text, normalise_for_match
from policy_mapper.map_policy import (
    CSV_COLUMNS,
    Retriever,
    map_chunks,
    parse_llm_json,
    postprocess,
    render_prompt,
    write_csv,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "policy_mapper" / "samples" / "sample_privacy_policy.md"


def test_sample_policy_chunks_have_offsets_and_verbatim_text():
    text, chunks = chunk_file(SAMPLE)
    assert len(chunks) >= 8
    assert text.strip()
    for c in chunks:
        assert c.text == text[c.char_start:c.char_end]
        assert c.page >= 1
        assert c.tokens == estimate_tokens(c.text)
        assert c.section
    # Every heading section becomes a chunk with a recognisable section path.
    assert any("Scope and notice" in c.section for c in chunks)
    assert any("Lawful consent and withdrawal" in c.section for c in chunks)
    assert any("Children's data" in c.section for c in chunks)


def test_long_text_splits_with_overlap_and_respects_target():
    text = "\n\n".join(f"## Section {i}\n\n" + ("This sentence explains control evidence. " * 80) for i in range(3))
    chunks = chunk_text(text, target_tokens=120, overlap_tokens=20)
    assert len(chunks) > 3
    for c in chunks:
        assert c.tokens > 0
    # Consecutive chunks overlap on the same section.
    same = [c for c in chunks if c.section.endswith("Section 0")]
    assert len(same) >= 2
    assert same[0].char_end > same[1].char_start


def test_empty_text_has_no_chunks():
    assert chunk_text("   \n\n  ") == []


def test_extract_text_rejects_unsupported_suffix(tmp_path):
    bad = tmp_path / "policy.docx"
    bad.write_bytes(b"x")
    try:
        extract_text(bad)
    except ValueError as exc:
        assert "unsupported" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_retriever_ranks_relevant_controls_top():
    controls = load_catalogue()
    r = Retriever(controls)
    _, chunks = chunk_file(SAMPLE)
    by_section = {c.section.split(" > ")[-1]: c for c in chunks}
    consent = by_section["2. Lawful consent and withdrawal"]
    ids = [c.id for c in r.candidates(consent, limit=5)]
    assert "DPDP-02" in ids
    children = by_section["5. Children's data"]
    assert "DPDP-11" in [c.id for c in r.candidates(children, limit=5)]
    mfa_chunk = by_section["6. Security safeguards, logging and breach notification"]
    assert "DPDP-05" in [c.id for c in r.candidates(mfa_chunk, limit=5)]


def test_render_prompt_uses_candidates_and_chunk():
    controls = load_catalogue()
    _, chunks = chunk_file(SAMPLE)
    chunk = chunks[1]
    cands = Retriever(controls).candidates(chunk, limit=3)
    template = (ROOT / "policy_mapper" / "prompts" / "map_control.txt").read_text(encoding="utf-8")
    prompt = render_prompt(template, chunk, cands, "sample.md")
    assert "{{" not in prompt
    for c in cands:
        assert c.id in prompt
        assert c.title in prompt
    assert chunk.text in prompt
    assert "Return JSON only" in prompt


def _chunk():
    _, chunks = chunk_file(SAMPLE)
    return next(c for c in chunks if "Scope and notice" in c.section)


def test_postprocess_rejects_unknown_id_and_fabricated_excerpt():
    chunk = _chunk()
    controls = load_catalogue()
    ids = {c.id for c in controls}
    automated = {c.id for c in controls if not c.manual}
    real_excerpt = "we provide a clear and itemised privacy notice describing the categories of personal data we collect"
    assert normalise_for_match(real_excerpt) in normalise_for_match(chunk.text)
    raw = [
        {"control_id": "ISO-A.5.17", "confidence": 0.4, "excerpt": real_excerpt, "mapping_type": "partial", "rationale": "notice"},
        {"control_id": "NOPE-99", "confidence": 0.9, "excerpt": real_excerpt, "mapping_type": "full", "rationale": "x"},
        {"control_id": "DPDP-01", "confidence": 0.9, "excerpt": "this sentence is not in the chunk at all", "mapping_type": "full", "rationale": "x"},
        {"control_id": "DPDP-01", "confidence": 0.9, "excerpt": real_excerpt, "mapping_type": "bogus", "rationale": "x"},
    ]
    rows, rejected = postprocess(raw, chunk, {"ISO-A.5.17", "DPDP-01"}, ids, automated, "sample.md")
    assert [r["control_id"] for r in rows] == ["ISO-A.5.17"]
    row = rows[0]
    assert row["needs_human_review"] == "true"  # confidence < 0.7 and automated control
    assert row["reviewer_decision"] == ""
    assert row["reviewer_notes"] == ""
    assert [r["needs_human_review"] for r in rows] == ["true"]
    assert any("unknown control_id NOPE-99" in r for r in rejected)
    assert any("excerpt not verbatim" in r for r in rejected)
    assert any("mapping_type" in r for r in rejected)


def test_postprocess_low_confidence_and_manual_control_flags():
    chunk = _chunk()
    controls = load_catalogue()
    ids = {c.id for c in controls}
    automated = {c.id for c in controls if not c.manual}
    excerpt = "we provide a clear and itemised privacy notice"
    raw = [{"control_id": "DPDP-01", "confidence": 0.95, "excerpt": excerpt, "mapping_type": "partial", "rationale": "notice"}]
    rows, rejected = postprocess(raw, chunk, {"DPDP-01"}, ids, automated, "sample.md")
    assert len(rows) == 1 and not rejected
    # DPDP-01 is manual: high confidence still requires human review because < 0.7 is false.
    assert rows[0]["needs_human_review"] == "false"
    raw2 = [{"control_id": "DPDP-01", "confidence": 0.5, "excerpt": excerpt, "mapping_type": "partial", "rationale": "notice"}]
    rows2, _ = postprocess(raw2, chunk, {"DPDP-01"}, ids, automated, "sample.md")
    assert rows2[0]["needs_human_review"] == "true"


def test_parse_llm_json_handles_fences_and_wrappers():
    assert parse_llm_json("[]") == []
    assert parse_llm_json("```json\n[{\"a\": 1}]\n```") == [{"a": 1}]
    assert parse_llm_json("prefix [{\"a\": 1}] suffix") == [{"a": 1}]
    assert parse_llm_json('{"matches": [{"a": 1}]}') == [{"a": 1}]


def test_map_chunks_with_mock_llm_writes_csv_and_never_touches_results(tmp_path):
    controls = load_catalogue()
    _, chunks = chunk_file(SAMPLE)
    before = {p: p.read_bytes() for p in (ROOT / "results").glob("*.json")}

    def fake_call(provider, prompt):
        assert provider == "ollama"
        # Pull the exact chunk text out of the prompt and quote a verbatim sentence.
        start = prompt.index('"""') + 3
        end = prompt.index('"""', start)
        chunk_text_value = prompt[start:end]
        sentence = "We collect personal data only with the free, specific, informed, unconditional"
        if sentence in chunk_text_value:
            return (
                '[{"control_id": "DPDP-02", "confidence": 0.9, '
                f'"excerpt": "{sentence}", "mapping_type": "partial", "rationale": "consent"}}, '
                '{"control_id": "FAKE-1", "confidence": 0.9, "excerpt": "x", "mapping_type": "full", "rationale": "bad"}]'
            )
        return "[]"

    rows, rejected, stats = map_chunks(
        "sample.md", chunks, controls, provider="ollama", call_fn=fake_call, max_chunks=3
    )
    assert stats["api_calls"] == 3
    assert rows and all(r["control_id"] == "DPDP-02" for r in rows)
    assert any("unknown control_id FAKE-1" in r for r in rejected)
    out = write_csv(rows, tmp_path / "suggestions.csv")
    with out.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        assert reader.fieldnames == CSV_COLUMNS
        data = list(reader)
    assert data[0]["reviewer_decision"] == ""
    assert data[0]["policy_file"] == "sample.md"
    assert data[0]["needs_human_review"] == "false"  # DPDP-02 is manual and confidence >= 0.7
    after = {p: p.read_bytes() for p in (ROOT / "results").glob("*.json")}
    assert before == after


def test_map_chunks_skips_failed_chunk_without_guessing():
    controls = load_catalogue()
    _, chunks = chunk_file(SAMPLE)
    calls = {"n": 0}

    def flaky(provider, prompt):
        calls["n"] += 1
        raise RuntimeError("network down")

    rows, rejected, stats = map_chunks("sample.md", chunks, controls, "ollama", flaky, max_chunks=2)
    assert rows == [] and rejected == []
    assert stats["errors"] == 2 and stats["suggestions"] == 0


def test_policy_mapper_dry_run_cli_is_offline_and_requires_no_key(tmp_path):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "policy_mapper.map_policy",
            str(SAMPLE),
            "--provider",
            "openai",
            "--dry-run",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "DRY RUN" in out
    assert "no network call" in out
    assert "chunks:" in out
    assert "estimated_chunk_tokens:" in out
    assert "never modifies results/" in out
    # No CSV written in dry-run mode.
    assert not list((ROOT / "report" / "out").glob("**/policy_mapping_suggestions.csv"))
