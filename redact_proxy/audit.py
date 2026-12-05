"""`redact-proxy audit`: what the proxy would have caught in past sessions.

Walks Claude Code transcripts (~/.claude/projects/**/*.jsonl), runs every
user-side text (typed prompts, tool_result contents) through the same
Redactor pipeline the proxy uses, and reports the findings with values
masked. Reads transcripts only; never logs values.

Findings are recovered from placeholders (no redactor changes): a
placeholder in `regex_redact(text)` is layer `regex`; one that only
appears in `redact(text)` is layer `opf`. The value comes from
`reverse`, read right after each call (redact() clears it at 4096).
"""

from __future__ import annotations

import json
import re
import sys
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

from redact_proxy.redactor import PLACEHOLDER_RE, Redactor

PROJECTS_DIR = Path.home() / ".claude" / "projects"

# Every OPF label (the model's id2label, `private_` prefix stripped).
ALL_CATEGORIES = frozenset(
    {"account_number", "secret", "person", "email", "phone", "address", "date", "url"}
)

SNIPPET_CHARS = 40
_WS_RUN = re.compile(r"\s+")


@dataclass
class Text:
    project: str
    date: str
    session_id: str
    kind: str  # user_text | tool_result
    transcript: str  # full path
    text: str
    line: int = 0  # 1-based line in `transcript`


@dataclass
class Finding:
    project: str
    date: str
    session_id: str
    kind: str
    transcript: str
    layer: str  # regex | opf
    category: str
    length: int
    value: str  # masked unless --show-values
    snippet: str
    line: int = 0

    @property
    def location(self) -> str:
        return f"{self.transcript}:{self.line}"


# --- transcript walker (ported from opf-benchmarks cc_audit/build_corpus.py)


def _entries(path: Path) -> Iterator[tuple[int, dict]]:
    """(1-based line number, entry) for each JSON object line."""
    with path.open(encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict):
                yield lineno, entry


def _project_name(path: Path) -> str:
    """Project label from the first entry's `cwd`, else the dir name."""
    home = str(Path.home())
    for _, entry in _entries(path):
        cwd = entry.get("cwd")
        if isinstance(cwd, str) and cwd:
            return cwd[len(home) + 1 :] if cwd.startswith(home + "/") else cwd
    return path.parent.name


def _block_text(block: object) -> tuple[str, str] | None:
    """(kind, text) for a user-message content block, or None to skip."""
    if not isinstance(block, dict):
        return None
    btype = block.get("type")
    if btype == "text" and isinstance(block.get("text"), str):
        return ("user_text", block["text"])
    if btype == "tool_result":
        content = block.get("content")
        if isinstance(content, str):
            return ("tool_result", content)
        if isinstance(content, list):
            parts = [
                b.get("text", "")
                for b in content
                if isinstance(b, dict) and b.get("type") == "text"
            ]
            if parts:
                return ("tool_result", "\n".join(parts))
    return None


_REMINDER = re.compile(r"<system-reminder>.*?</system-reminder>", re.DOTALL)


def _strip_system_noise(text: str) -> str | None:
    """`text` without harness-injected reminders; None if nothing else is left."""
    text = _REMINDER.sub("", text)
    s = text.strip()
    if not s or (s.startswith("<command-name>") and s.endswith("</command-name>")):
        return None
    return text


def _user_blocks(entry: dict) -> Iterator[tuple[str, str]]:
    if entry.get("type") != "user":
        return
    message = entry.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, str):
        yield ("user_text", content)
    elif isinstance(content, list):
        for block in content:
            if (got := _block_text(block)) is not None:
                yield got


# claude-mem's observer replays other sessions' content: double counts, and
# its "user_text" is not something the user typed.
OBSERVER_MARK = ".claude-mem/observer-sessions"


def iter_texts(
    projects_dir: Path,
    since: str | None = None,
    project: str | None = None,
    include_observers: bool = False,
) -> Iterator[Text]:
    """User-side texts from every transcript, oldest file path first.

    `since` (YYYY-MM-DD) drops entries dated before it, and entries with
    no timestamp. `project` keeps projects whose name contains it.
    """
    for path in sorted(projects_dir.glob("**/*.jsonl")):
        name = _project_name(path)
        if project and project not in name:
            continue
        if not include_observers and OBSERVER_MARK in name:
            continue
        for lineno, entry in _entries(path):
            ts = entry.get("timestamp")
            date = ts[:10] if isinstance(ts, str) else ""
            if since and date < since:
                continue
            for kind, raw in _user_blocks(entry):
                if (text := _strip_system_noise(raw)) is None:
                    continue
                yield Text(
                    project=name,
                    date=date,
                    session_id=str(entry.get("sessionId") or ""),
                    kind=kind,
                    transcript=str(path),
                    text=text,
                    line=lineno,
                )


# --- scanning


MASK_CAP = 40


def mask(value: str) -> str:
    """First 4 chars + █ for the rest; values of 8 chars or fewer fully masked.

    Long values (PEM blocks) cap the █ run and note the real length.
    """
    if len(value) <= 8:
        return "█" * len(value)
    if len(value) > MASK_CAP:
        return value[:4] + "█" * 10 + f" ({len(value)} chars)"
    return value[:4] + "█" * (len(value) - 4)


def scan_text(r: Redactor, t: Text, show_values: bool = False) -> list[Finding]:
    """One finding per distinct value the proxy would have redacted in `t`."""
    already = set(PLACEHOLDER_RE.findall(t.text))  # literal placeholders in history
    regex_out = r.regex_redact(t.text)
    regex_phs = set(PLACEHOLDER_RE.findall(regex_out))
    values = {ph: r.reverse.get(ph) for ph in regex_phs}
    full = r.redact(t.text)
    for ph in PLACEHOLDER_RE.findall(full):
        values[ph] = r.reverse.get(ph) or values.get(ph)
    found = {
        ph: v
        for ph, v in values.items()
        # A placeholder already in the text (an earlier session's) is not a
        # finding, unless the raw value is here too.
        if v is not None and ph in full and (ph not in already or v in t.text)
    }
    shown = {ph: (v if show_values else mask(v)) for ph, v in found.items()}

    if not show_values:
        # OPF replaces only the spans it flags: an unflagged copy of a found
        # value can still sit raw in `full`. Mask every copy before cutting
        # snippets, so none is left half-raw at a snippet edge. Placeholders
        # (split out by the capture group) are left intact.
        parts = re.split(f"({PLACEHOLDER_RE.pattern})", full)
        for v in sorted(found.values(), key=len, reverse=True):
            parts[::2] = [p.replace(v, mask(v)) for p in parts[::2]]
        full = "".join(parts)

    # One pass: swap every found placeholder for its shown value (so
    # neighbours read masked, not as half-cut placeholders) and note where
    # each one's first copy lands.
    parts, start, pos, n = [], 0, {}, 0
    for m in PLACEHOLDER_RE.finditer(full):
        s = shown.get(m.group(0), m.group(0))
        parts += [full[start : m.start()], s]
        n += m.start() - start
        pos.setdefault(m.group(0), n)
        n += len(s)
        start = m.end()
    disp = "".join(parts) + full[start:]

    findings = []
    for ph, value in found.items():
        i = pos[ph]
        snippet = disp[max(0, i - SNIPPET_CHARS) : i + len(shown[ph]) + SNIPPET_CHARS]
        findings.append(
            Finding(
                project=t.project,
                date=t.date,
                session_id=t.session_id,
                kind=t.kind,
                transcript=t.transcript,
                layer="regex" if ph in regex_phs else "opf",
                category=ph[1:-1].split(":")[1],
                length=len(value),
                value=shown[ph],
                snippet=_WS_RUN.sub(" ", snippet).strip(),
                line=t.line,
            )
        )
    return findings


def _fmt_secs(s: float) -> str:
    s = int(s)
    return (
        f"{s // 3600}h{s % 3600 // 60:02d}m"
        if s >= 3600
        else f"{s // 60}m{s % 60:02d}s"
    )


def scan(r: Redactor, texts: list[Text], show_values: bool = False) -> list[Finding]:
    """Scan every text, reporting progress (texts/s, ETA) on stderr."""
    err = sys.stderr
    total_chars = sum(len(t.text) for t in texts) or 1
    findings: list[Finding] = []
    done_chars = 0
    start = last = time.monotonic()
    tty = err.isatty()
    for n, t in enumerate(texts, 1):
        findings += scan_text(r, t, show_values)
        done_chars += len(t.text)
        now = time.monotonic()
        if now - last >= 1 or n == len(texts):
            last = now
            elapsed = max(now - start, 1e-6)
            eta = (total_chars - done_chars) / max(done_chars / elapsed, 1e-6)
            line = (
                f"  {n}/{len(texts)} texts · {n / elapsed:.1f} texts/s · "
                f"{len(findings)} findings · ETA {_fmt_secs(eta)}"
            )
            print(("\r" + line) if tty else line, end="" if tty else "\n", file=err)
    if tty and texts:
        print(file=err)
    return findings


# --- report


def report(findings: list[Finding], n_transcripts: int, n_texts: int, top: int) -> str:
    def counts(key: str) -> str:
        c = Counter(getattr(f, key) for f in findings)
        return ", ".join(f"{k} {v}" for k, v in c.most_common()) or "-"

    # Resumed/forked sessions copy history into new files: same value again.
    distinct = len({(f.category, f.value) for f in findings})
    head = f"scanned {n_transcripts} transcripts, {n_texts} texts: "
    lines = [
        f"{head}{len(findings)} findings ({distinct} distinct values)",
        f"  by category: {counts('category')}",
        f"  by layer:    {counts('layer')}",
        f"  by kind:     {counts('kind')}",
        "  (tool_result = the agent read it, user_text = you typed or pasted it)",
    ]
    if findings:
        lines.append("\nper project:")
        for proj, n in Counter(f.project for f in findings).most_common():
            lines.append(f"  {n:>5}  {proj}")
        newest = sorted(findings, key=lambda f: f.date, reverse=True)[:top]
        lines.append(f"\nnewest {len(newest)} findings:")
        for f in newest:
            lines.append(
                f"  {f.date or '?':<10} {f.project}  {f.kind} {f.layer} "
                f"{f.category}  {f.value}"
            )
            lines.append(f"      …{f.snippet}…")
            lines.append(f"      {f.location}")
    return "\n".join(lines)


def to_json_lines(findings: list[Finding]) -> str:
    return "\n".join(
        json.dumps({**asdict(f), "location": f.location}, ensure_ascii=False)
        for f in findings
    )
