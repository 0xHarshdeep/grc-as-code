"""Split policy documents into citation-friendly chunks.

Text is split by markdown/bold headings first, then into ~600-token chunks
with an ~80-token overlap. Each chunk keeps its section path and character
offsets into the extracted document so every excerpt can be verified as a
verbatim substring of the source.

Token counts are rough estimates (words * 1.33, floored at chars / 4) so the
mapper can show cost before any network call.
"""
from __future__ import annotations

import math
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
NUMBERED_HEADING_RE = re.compile(r"^(\d+(?:\.\d+)*)[.)]?\s+([A-Z][^.!?]{2,80})$")
PAGE_NUMBER_RE = re.compile(r"^\s*(?:page\s+)?\d+\s*(?:of\s+\d+)?\s*$", re.I)
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?;:])\s+")
WHITESPACE_RE = re.compile(r"\s+")


@dataclass
class Chunk:
    chunk_id: str
    section: str
    text: str
    char_start: int
    char_end: int
    page: int
    tokens: int

    def to_dict(self) -> dict:
        return asdict(self)


def estimate_tokens(text: str) -> int:
    words = len(text.split())
    if not words:
        return 0
    return max(1, int(math.ceil(max(words * 1.33, len(text) / 4.0))))


def extract_text(path: str | Path) -> str:
    """Read .md/.txt directly; extract PDF with pdftotext (or pypdf if present)."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix in (".md", ".txt", ".markdown", ".rst"):
        return path.read_text(encoding="utf-8")
    if suffix == ".pdf":
        if shutil.which("pdftotext"):
            out = subprocess.run(
                ["pdftotext", "-layout", str(path), "-"],
                capture_output=True,
                text=True,
                check=True,
            )
            return _strip_pdf_noise(out.stdout)
        try:
            from pypdf import PdfReader  # optional dependency

            reader = PdfReader(str(path))
            return "\n\f\n".join((p.extract_text() or "") for p in reader.pages)
        except ImportError as exc:
            raise RuntimeError(
                "PDF input needs the `pdftotext` binary or the optional pypdf package"
            ) from exc
    raise ValueError(f"unsupported policy file type: {path.suffix or '(none)'}")


def _strip_pdf_noise(text: str) -> str:
    """Drop bare page numbers and running 'Page N of M' lines from PDF text."""
    pages = text.split("\f")
    cleaned_pages = []
    for page in pages:
        lines = []
        for line in page.splitlines():
            if PAGE_NUMBER_RE.match(line):
                continue
            lines.append(line)
        cleaned_pages.append("\n".join(lines).strip("\n"))
    return "\f".join(cleaned_pages)


def _section_spans(text: str) -> list[tuple[str, int, int]]:
    """Return (section path, content_start, content_end) spans split on headings."""
    lines = text.splitlines(keepends=True)
    offsets = []
    pos = 0
    for line in lines:
        offsets.append(pos)
        pos += len(line)

    headings: list[tuple[int, int, str]] = []  # (line index, level, title)
    for i, line in enumerate(lines):
        stripped = line.strip()
        m = HEADING_RE.match(stripped)
        if m:
            headings.append((i, len(m.group(1)), m.group(2).strip()))
            continue
        m2 = NUMBERED_HEADING_RE.match(stripped)
        if m2:
            level = m2.group(1).count(".") + 1
            headings.append((i, level, stripped.rstrip(".:")))
        elif stripped and stripped.endswith(":") and len(stripped) < 70 and not stripped.startswith(("-", "*", "•")):
            # Plain "Heading:" lines in text policies.
            headings.append((i, 2, stripped.rstrip(":")))

    spans: list[tuple[str, int, int]] = []
    stack: list[tuple[int, str]] = []
    if not headings:
        return [("(document)", 0, len(text))]
    first_heading_line = headings[0][0]
    if first_heading_line > 0 and text[: offsets[first_heading_line]].strip():
        spans.append(("(preamble)", 0, offsets[first_heading_line]))
    for idx, (line_i, level, title) in enumerate(headings):
        stack = [(lvl, t) for lvl, t in stack if lvl < level]
        stack.append((level, title))
        content_start = offsets[line_i] + len(lines[line_i])
        if idx + 1 < len(headings):
            content_end = offsets[headings[idx + 1][0]]
        else:
            content_end = len(text)
        if content_end > content_start:
            spans.append((" > ".join(t for _, t in stack), content_start, content_end))
    return spans


def _trimmed_spans(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """Split a section into trimmed paragraph/sentence spans with char offsets."""
    paragraph_spans: list[tuple[int, int]] = []
    cursor = start
    while cursor < end:
        # Skip blank lines between paragraphs.
        while cursor < end and text[cursor].isspace():
            cursor += 1
        if cursor >= end:
            break
        s = cursor
        while cursor < end and not (text[cursor] == "\n" and text[cursor + 1 : cursor + 2].isspace() if cursor + 1 < end else False):
            cursor += 1
        e = cursor
        # Trim trailing newline whitespace that belongs to the separator.
        while e > s and text[e - 1].isspace():
            e -= 1
        if e > s:
            paragraph_spans.append((s, e))
    return paragraph_spans


def _split_long_span(text: str, start: int, end: int, target_tokens: int) -> list[tuple[int, int]]:
    raw = text[start:end]
    if estimate_tokens(raw) <= target_tokens:
        return [(start, end)]
    pieces: list[tuple[int, int]] = []
    cursor = start
    for m in SENTENCE_SPLIT_RE.finditer(text, start, end):
        s, e = cursor, m.start()
        chunk = text[s:e].strip()
        if chunk:
            lead = len(text[s:e]) - len(text[s:e].lstrip())
            trail = len(text[s:e]) - len(text[s:e].rstrip())
            pieces.append((s + lead, e - trail))
        cursor = m.end()
    tail = text[cursor:end].strip()
    if tail:
        lead = len(text[cursor:end]) - len(text[cursor:end].lstrip())
        trail = len(text[cursor:end]) - len(text[cursor:end].rstrip())
        pieces.append((cursor + lead, end - trail))
    if not pieces:
        return [(start, end)]
    # If a single sentence is still too long, hard-split on whitespace near the target.
    out: list[tuple[int, int]] = []
    for s, e in pieces:
        if estimate_tokens(text[s:e]) <= target_tokens:
            out.append((s, e))
            continue
        pos = s
        while pos < e:
            approx_chars = max(80, target_tokens * 4)
            cut = min(e, pos + approx_chars)
            if cut < e:
                ws = text.rfind(" ", pos, cut)
                if ws > pos:
                    cut = ws
            seg = text[pos:cut].strip()
            if seg:
                lead = len(text[pos:cut]) - len(text[pos:cut].lstrip())
                trail = len(text[pos:cut]) - len(text[pos:cut].rstrip())
                out.append((pos + lead, cut - trail))
            pos = cut
            while pos < e and text[pos].isspace():
                pos += 1
    return out


def _tail_overlap(text: str, start: int, end: int, overlap_tokens: int) -> int:
    """Return the char offset where an overlap tail should begin (within start..end)."""
    if overlap_tokens <= 0 or end <= start:
        return end
    words = text[start:end].split()
    if not words:
        return end
    # Take whole words from the end worth roughly overlap_tokens.
    count = max(1, min(len(words), int(overlap_tokens / 1.33)))
    tail_words = words[-count:]
    tail = " ".join(tail_words)
    idx = text.rfind(tail, start, end)
    if idx != -1:
        # Include trailing whitespace between tail and end so slices stay contiguous.
        return idx
    approx = max(0, len(text[start:end]) - int(count * 5))
    return start + approx


def chunk_text(
    text: str,
    target_tokens: int = 600,
    overlap_tokens: int = 80,
) -> list[Chunk]:
    """Split text into heading-aware chunks with char offsets and overlap."""
    if not text.strip():
        return []
    chunks: list[Chunk] = []
    counter = 0

    for section, sec_start, sec_end in _section_spans(text):
        paragraphs = _trimmed_spans(text, sec_start, sec_end)
        spans: list[tuple[int, int]] = []
        for s, e in paragraphs:
            spans.extend(_split_long_span(text, s, e, target_tokens))
        if not spans:
            continue

        groups: list[tuple[int, int]] = []
        cur_s: int | None = None
        cur_e: int | None = None
        for s, e in spans:
            if cur_s is None:
                cur_s, cur_e = s, e
                continue
            candidate = text[cur_s:e]
            if estimate_tokens(candidate) > target_tokens and cur_e is not None:
                groups.append((cur_s, cur_e))
                cur_s, cur_e = s, e
            else:
                cur_e = e
        if cur_s is not None and cur_e is not None:
            groups.append((cur_s, cur_e))

        for i, (gs, ge) in enumerate(groups):
            out_start = gs
            if i > 0 and overlap_tokens > 0:
                prev_s, prev_e = groups[i - 1]
                overlap_start = _tail_overlap(text, prev_s, prev_e, overlap_tokens)
                if overlap_start < gs and text[overlap_start:gs].strip():
                    out_start = overlap_start
            chunk_text_value = text[out_start:ge]
            if not chunk_text_value.strip():
                continue
            counter += 1
            page = text[:out_start].count("\f") + 1
            chunks.append(
                Chunk(
                    chunk_id=f"c{counter:03d}",
                    section=section,
                    text=chunk_text_value,
                    char_start=out_start,
                    char_end=ge,
                    page=page,
                    tokens=estimate_tokens(chunk_text_value),
                )
            )
    return chunks


def chunk_file(
    path: str | Path,
    target_tokens: int = 600,
    overlap_tokens: int = 80,
) -> tuple[str, list[Chunk]]:
    text = extract_text(path)
    return text, chunk_text(text, target_tokens=target_tokens, overlap_tokens=overlap_tokens)


def normalise_for_match(value: str) -> str:
    return WHITESPACE_RE.sub(" ", value).strip().lower()
