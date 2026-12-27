#!/usr/bin/env python3
"""Optional LLM policy-document mapper — suggestions for human review only.

This CLI never changes `results/`, never sets a control status and never counts
a policy sentence as technical evidence. It chunks a policy, retrieves the top
candidate controls by keyword relevance, asks an LLM for strict JSON mappings,
then validates every control id against the catalogue and every excerpt as a
verbatim substring of the chunk. Output CSV rows are left blank for a reviewer.

Examples:
  python -m policy_mapper.map_policy policy_mapper/samples/sample_privacy_policy.md --provider ollama --dry-run
  python -m policy_mapper.map_policy policy.md --provider ollama
  python -m policy_mapper.map_policy policy.md --provider openai --out report/out/2026-12-27/policy_mapping_suggestions.csv

`--dry-run` prints chunk count, token estimates and candidate retrieval stats
without any network call and without requiring an API key.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import sys
from collections import Counter
from datetime import date as date_cls
from pathlib import Path
from typing import Callable
from urllib import request as urlrequest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.catalogue import load_catalogue
from engine.models import Control
from policy_mapper.chunker import Chunk, chunk_file, normalise_for_match

PROMPT_PATH = ROOT / "policy_mapper" / "prompts" / "map_control.txt"
CSV_COLUMNS = [
    "policy_file",
    "chunk_id",
    "page",
    "excerpt",
    "control_id",
    "confidence",
    "mapping_type",
    "rationale",
    "needs_human_review",
    "reviewer_decision",
    "reviewer_notes",
]

STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "by", "at", "from",
    "is", "are", "be", "as", "that", "this", "it", "its", "must", "should", "all", "any",
    "each", "not", "no", "we", "our", "their", "they", "has", "have", "been", "will",
    "can", "may", "where", "when", "which", "who", "what", "how", "into", "under", "over",
    "such", "other", "than", "then", "there", "these", "those", "also", "only", "more",
    "most", "some", "any", "per", "via", "if", "but", "so", "do", "does", "did", "up",
}

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9\-\./]{1,}")


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOPWORDS and len(t) > 1]


def control_document(control: Control) -> str:
    return f"{control.id} {control.ref} {control.title} {control.intent} {control.theme} {control.severity}"


class Retriever:
    """Tiny stdlib BM25-style keyword index over control title + intent + theme."""

    def __init__(self, controls: list[Control]):
        self.controls = controls
        self.docs = [Counter(tokenize(control_document(c))) for c in controls]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avg_len = (sum(self.lengths) / len(self.lengths)) if self.lengths else 1.0
        df: Counter = Counter()
        for doc in self.docs:
            for term in doc:
                df[term] += 1
        n = max(len(controls), 1)
        self.idf = {term: math.log(1 + (n - freq + 0.5) / (freq + 0.5)) for term, freq in df.items()}

    def candidates(self, chunk: Chunk, limit: int = 12) -> list[Control]:
        query_tokens = tokenize(chunk.text)
        if not query_tokens:
            return self.controls[:limit]
        q_counts = Counter(query_tokens)
        scored: list[tuple[float, str, Control]] = []
        k1, b = 1.5, 0.75
        for control, doc, dl in zip(self.controls, self.docs, self.lengths):
            score = 0.0
            for term, qf in q_counts.items():
                tf = doc.get(term, 0)
                if not tf:
                    continue
                idf = self.idf.get(term, 0.0)
                denom = tf + k1 * (1 - b + b * (dl / self.avg_len if self.avg_len else 1.0))
                score += idf * (tf * (k1 + 1) / denom) * (1 + math.log(qf))
            if score > 0:
                scored.append((score, control.id, control))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [c for _, _, c in scored[:limit]]


def render_prompt(template: str, chunk: Chunk, candidates: list[Control], policy_file: str) -> str:
    def replace_each(match: re.Match) -> str:
        block = match.group(1)
        lines = []
        for c in candidates:
            line = block
            line = line.replace("{{id}}", c.id).replace("{{title}}", c.title).replace("{{intent}}", c.intent)
            lines.append(line)
        return "".join(lines)

    rendered = re.sub(r"\{\{#each candidates\}\}(.*?)\{\{/each\}\}", replace_each, template, flags=re.S)
    rendered = rendered.replace("{{file}}", policy_file)
    rendered = rendered.replace("{{page}}", str(chunk.page))
    rendered = rendered.replace("{{section}}", chunk.section)
    rendered = rendered.replace("{{chunk}}", chunk.text)
    return rendered


def parse_llm_json(raw: str) -> list:
    """Extract a JSON array (or {matches: [...]}) from an LLM response."""
    text = raw.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, flags=re.S)
    if fence:
        text = fence.group(1).strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("[")
        end = text.rfind("]")
        if start == -1 or end == -1 or end <= start:
            raise
        obj = json.loads(text[start : end + 1])
    if isinstance(obj, dict):
        obj = obj.get("matches", obj.get("mappings", []))
    if not isinstance(obj, list):
        raise ValueError("LLM response is not a JSON list")
    return obj


def _excerpt_grounded(excerpt: str, chunk_text: str) -> bool:
    needle = normalise_for_match(excerpt)
    haystack = normalise_for_match(chunk_text)
    return bool(needle) and needle in haystack


def postprocess(
    raw_items: list,
    chunk: Chunk,
    candidate_ids: set[str],
    catalogue_ids: set[str],
    automated_ids: set[str],
    policy_file: str,
) -> tuple[list[dict], list[str]]:
    """Validate LLM rows; drop hallucinated ids/excerpts and flag review needs."""
    rows: list[dict] = []
    rejected: list[str] = []
    for item in raw_items:
        if not isinstance(item, dict):
            rejected.append("non-object item")
            continue
        control_id = str(item.get("control_id", "")).strip()
        excerpt = str(item.get("excerpt", item.get("matched_excerpt", ""))).strip().strip('"').strip("'")
        mapping_type = str(item.get("mapping_type", "partial")).strip().lower()
        if mapping_type not in ("full", "partial"):
            rejected.append(f"{control_id or '?'}: mapping_type={mapping_type!r}")
            continue
        if not control_id or control_id not in catalogue_ids:
            rejected.append(f"unknown control_id {control_id or '(empty)'}")
            continue
        if control_id not in candidate_ids:
            rejected.append(f"control_id {control_id} not in candidate list")
            continue
        if not excerpt or not _excerpt_grounded(excerpt, chunk.text):
            rejected.append(f"{control_id}: excerpt not verbatim in chunk")
            continue
        try:
            confidence = float(item.get("confidence", 0.0))
        except (TypeError, ValueError):
            rejected.append(f"{control_id}: invalid confidence")
            continue
        confidence = max(0.0, min(1.0, confidence))
        rationale = str(item.get("rationale", "")).strip()
        needs_review = confidence < 0.7 or control_id in automated_ids
        rows.append(
            {
                "policy_file": policy_file,
                "chunk_id": chunk.chunk_id,
                "page": chunk.page,
                "excerpt": excerpt,
                "control_id": control_id,
                "confidence": f"{confidence:.2f}",
                "mapping_type": mapping_type,
                "rationale": rationale,
                "needs_human_review": "true" if needs_review else "false",
                "reviewer_decision": "",
                "reviewer_notes": "",
            }
        )
    return rows, rejected


def provider_request(provider: str, prompt: str) -> str:
    """Call the chosen LLM provider once and return the raw text response.

    Only used when --dry-run is NOT passed. Ollama is local/free; OpenAI and
    Anthropic require the matching API key in the environment. Never pass real
    personal data in policy text to a remote API — redact or use Ollama.
    """
    if provider == "ollama":
        base = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
        model = os.environ.get("OLLAMA_MODEL", "llama3.2")
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0},
        }
        req = urlrequest.Request(
            f"{base}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlrequest.urlopen(req, timeout=180) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return str(body.get("response", ""))

    if provider == "openai":
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise SystemExit("OPENAI_API_KEY is not set (use --dry-run or --provider ollama for offline testing)")
        base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
        payload = {
            "model": model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": "Return strict JSON only."},
                {"role": "user", "content": prompt},
            ],
        }
        req = urlrequest.Request(
            f"{base}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            method="POST",
        )
        with urlrequest.urlopen(req, timeout=180) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return str(body["choices"][0]["message"]["content"])

    if provider == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise SystemExit("ANTHROPIC_API_KEY is not set (use --dry-run or --provider ollama for offline testing)")
        base = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
        model = os.environ.get("ANTHROPIC_MODEL", "claude-3-5-haiku-latest")
        payload = {
            "model": model,
            "max_tokens": 2048,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}],
        }
        req = urlrequest.Request(
            f"{base}/v1/messages",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        with urlrequest.urlopen(req, timeout=180) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        parts = [b.get("text", "") for b in body.get("content", []) if b.get("type") == "text"]
        return "".join(parts)

    raise ValueError(f"unknown provider: {provider}")


def map_chunks(
    policy_file: str,
    chunks: list[Chunk],
    controls: list[Control],
    provider: str,
    call_fn: Callable[[str, str], str] = provider_request,
    template: str | None = None,
    top_k: int = 12,
    max_chunks: int | None = None,
) -> tuple[list[dict], list[str], dict]:
    """Run retrieval + provider + post-processing over chunks; never touches results/."""
    template = template if template is not None else PROMPT_PATH.read_text(encoding="utf-8")
    retriever = Retriever(controls)
    catalogue_ids = {c.id for c in controls}
    automated_ids = {c.id for c in controls if not c.manual}
    all_rows: list[dict] = []
    all_rejected: list[str] = []
    stats = {"chunks": 0, "api_calls": 0, "suggestions": 0, "rejected": 0, "errors": 0}
    selected = chunks[:max_chunks] if max_chunks else chunks
    for chunk in selected:
        candidates = retriever.candidates(chunk, limit=top_k)
        candidate_ids = {c.id for c in candidates}
        prompt = render_prompt(template, chunk, candidates, policy_file)
        stats["chunks"] += 1
        try:
            raw = call_fn(provider, prompt)
            stats["api_calls"] += 1
            items = parse_llm_json(raw)
        except Exception as exc:  # a failed chunk is skipped, never guessed
            stats["errors"] += 1
            print(f"warning: chunk {chunk.chunk_id} failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        rows, rejected = postprocess(
            items, chunk, candidate_ids, catalogue_ids, automated_ids, policy_file
        )
        all_rows.extend(rows)
        all_rejected.extend(rejected)
    stats["suggestions"] = len(all_rows)
    stats["rejected"] = len(all_rejected)
    return all_rows, all_rejected, stats


def write_csv(rows: list[dict], out_path: str | Path) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in CSV_COLUMNS})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Map policy text to candidate controls (suggestions only)")
    ap.add_argument("policy_file", help="Policy file (.md, .txt or .pdf)")
    ap.add_argument("--provider", choices=["ollama", "openai", "anthropic"], default="ollama")
    ap.add_argument("--dry-run", action="store_true",
                    help="Print chunk/token/candidate estimates; no network call and no API key required")
    ap.add_argument("--out", default=None,
                    help="CSV output path (default report/out/<date>/policy_mapping_suggestions.csv)")
    ap.add_argument("--date", default=None, help="Date used for default output path (YYYY-MM-DD)")
    ap.add_argument("--top-k", type=int, default=12, help="Candidate controls sent per chunk")
    ap.add_argument("--max-chunks", type=int, default=None, help="Limit chunks (useful for smoke tests)")
    ap.add_argument("--target-tokens", type=int, default=600)
    ap.add_argument("--overlap-tokens", type=int, default=80)
    ap.add_argument("--no-write", action="store_true", help="Print stats but do not write CSV")
    args = ap.parse_args(argv)

    policy_path = Path(args.policy_file)
    if not policy_path.exists():
        print(f"policy_mapper: file not found: {policy_path}", file=sys.stderr)
        return 1
    try:
        text, chunks = chunk_file(
            policy_path,
            target_tokens=args.target_tokens,
            overlap_tokens=args.overlap_tokens,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"policy_mapper: {exc}", file=sys.stderr)
        return 1
    controls = load_catalogue()
    retriever = Retriever(controls)
    selected = chunks[: args.max_chunks] if args.max_chunks else chunks
    total_tokens = sum(c.tokens for c in selected)
    # Prompt estimate: template overhead + candidate summaries (roughly 35 tokens each) + chunk.
    est_prompt_tokens = total_tokens + len(selected) * (60 + args.top_k * 35)

    out_path = Path(args.out) if args.out else ROOT / "report" / "out" / (args.date or date_cls.today().isoformat()) / "policy_mapping_suggestions.csv"

    if args.dry_run:
        print("policy_mapper DRY RUN — no network call, no API key required, no files written")
        print(f"policy_file: {policy_path}")
        print(f"extracted_chars: {len(text)}")
        print(f"chunks: {len(selected)} (target {args.target_tokens} tokens, overlap {args.overlap_tokens} tokens)")
        print(f"estimated_chunk_tokens: {total_tokens} (mean {round(total_tokens / max(len(selected), 1), 1)})")
        print(f"estimated_prompt_tokens_per_call: ~{est_prompt_tokens // max(len(selected), 1)}; total ~{est_prompt_tokens}")
        print(f"provider: {args.provider} (no request made)")
        print(f"candidate_controls_per_chunk: {args.top_k} (catalogue size {len(controls)})")
        print(f"would_write: {out_path} (suggestions only; never modifies results/)")
        for chunk in selected[:10]:
            cands = [c.id for c in retriever.candidates(chunk, limit=min(3, args.top_k))]
            print(f"  {chunk.chunk_id} p.{chunk.page} {chunk.tokens} tok [{chunk.section}] top: {', '.join(cands) or '-'}")
        if len(selected) > 10:
            print(f"  ... and {len(selected) - 10} more chunk(s)")
        print("NOTE: LLM mapping is suggestions only; it never sets a control status or changes results/.")
        return 0

    rows, rejected, stats = map_chunks(
        str(policy_path),
        chunks,
        controls,
        provider=args.provider,
        top_k=args.top_k,
        max_chunks=args.max_chunks,
    )
    if not args.no_write:
        out_path = write_csv(rows, out_path)
    print(
        f"policy_mapper: {stats['suggestions']} suggestion(s) from {stats['chunks']} chunk(s); "
        f"{stats['rejected']} rejected; {stats['errors']} chunk error(s)"
    )
    for reason in rejected[:20]:
        print(f"  rejected: {reason}")
    if not args.no_write:
        print(f"wrote {out_path}")
    print("NOTE: suggestions only, human review required; results/ is never modified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
