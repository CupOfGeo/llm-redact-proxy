"""`redact-proxy audit`: transcript walker, scan, and (key) value masking.

Fixture tokens are built programmatically so no token-shaped literal sits
in the repo (gitleaks) or passes through a redacting proxy.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import structlog
from click.testing import CliRunner

from redact_proxy import audit, cli
from redact_proxy.redactor import Redactor, _placeholder

GH_TOKEN = "ghp_" + "A" * 36  # obviously fake, GitHub-classic shaped
PASSWORD = "hunter" + "2"  # 7 chars: must be fully masked


def span_pipe(needle: str, label: str = "secret", first_only: bool = False):
    """Fake OPF pipe flagging `needle` in the chunk (no MLX in tests)."""

    def pipe(chunk: str):
        spans, start = [], 0
        while (i := chunk.find(needle, start)) != -1:
            spans.append({"entity_group": label, "start": i, "end": i + len(needle)})
            if first_only:
                break
            start = i + 1
        return spans

    return pipe


def _user(content, ts="2026-11-01T10:00:00Z") -> dict:
    return {
        "type": "user",
        "cwd": "/work/demo",
        "sessionId": "s1",
        "timestamp": ts,
        "message": {"role": "user", "content": content},
    }


@pytest.fixture(autouse=True)
def _reset_structlog():
    # The audit command calls log.configure() — global; don't leak it.
    yield
    structlog.reset_defaults()


@pytest.fixture
def projects(tmp_path: Path) -> Path:
    d = tmp_path / "projects" / "-work-demo"
    d.mkdir(parents=True)
    lines = [
        json.dumps(_user(f"please use {GH_TOKEN} for the push")),
        json.dumps(
            _user([{"type": "tool_result", "content": f"the password is {PASSWORD}"}])
        ),
        json.dumps(
            _user(
                [
                    {
                        "type": "tool_result",
                        "content": [
                            {"type": "text", "text": "list part one"},
                            {"type": "image"},
                            {"type": "text", "text": "list part two"},
                        ],
                    }
                ]
            )
        ),
        json.dumps(_user("<system-reminder>harness noise</system-reminder>")),
        json.dumps(_user("<command-name>/clear</command-name>")),
        json.dumps({"type": "assistant", "message": {"content": "not user side"}}),
        "{this is not json",
        json.dumps(["valid json", "not an object"]),
        json.dumps(_user("old prompt", ts="2025-01-01T00:00:00Z")),
    ]
    (d / "s1.jsonl").write_text("\n".join(lines) + "\n")
    return tmp_path / "projects"


def test_walker(projects: Path) -> None:
    texts = list(audit.iter_texts(projects))
    assert [(t.kind, t.text) for t in texts] == [
        ("user_text", f"please use {GH_TOKEN} for the push"),
        ("tool_result", f"the password is {PASSWORD}"),
        ("tool_result", "list part one\nlist part two"),
        ("user_text", "old prompt"),
    ]
    assert {t.project for t in texts} == {"/work/demo"}
    assert len(list(audit.iter_texts(projects, since="2026-01-01"))) == 3
    assert list(audit.iter_texts(projects, project="nope")) == []


def test_mask() -> None:
    assert audit.mask("12345678") == "█" * 8
    assert audit.mask("abcdefghij") == "abcd" + "█" * 6


def test_regex_floor_finding(projects: Path) -> None:
    texts = list(audit.iter_texts(projects))
    found = audit.scan(Redactor(), texts)
    assert len(found) == 1
    f = found[0]
    assert (f.category, f.layer, f.kind) == ("secret", "regex", "user_text")
    assert f.value == "ghp_" + "█" * 36
    assert GH_TOKEN not in f.snippet


def test_literal_placeholder_in_history_is_not_a_finding() -> None:
    ph = _placeholder("secret", "something-seen-in-an-earlier-session")
    t = audit.Text("p", "2026-11-01", "s", "user_text", "f", f"echo {ph}")
    assert audit.scan_text(Redactor(), t) == []


def test_unflagged_second_copy_is_masked_in_snippet() -> None:
    r = Redactor()
    r._pipe = span_pipe("swordfish99", first_only=True)
    t = audit.Text("p", "", "s", "tool_result", "f", "pw swordfish99 and swordfish99")
    (f,) = audit.scan_text(r, t)
    assert f.layer == "opf"
    assert "swordfish99" not in f.snippet


@pytest.fixture
def run_audit(monkeypatch, tmp_path: Path, projects: Path):
    """Invoke the CLI with an isolated config and a fake OPF layer."""
    for var in cli.cfgmod.ENV_VARS.values():
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("OPF_PROXY_CONFIG", str(tmp_path / "config.toml"))
    monkeypatch.setattr(
        Redactor, "load", lambda self: setattr(self, "_pipe", span_pipe(PASSWORD))
    )

    def run(*args: str):
        res = CliRunner().invoke(
            cli.cli, ["audit", "--projects-dir", str(projects), *args]
        )
        assert res.exit_code == 0, res.output
        return res

    return run


def test_no_raw_values_in_report(run_audit) -> None:
    res = run_audit()
    for stream in (res.stdout, res.stderr):
        assert GH_TOKEN not in stream
        assert PASSWORD not in stream
    assert "2 findings" in res.stdout
    assert "ghp_" + "█" * 36 in res.stdout
    assert "█" * len(PASSWORD) in res.stdout


def test_no_raw_values_in_json(run_audit) -> None:
    res = run_audit("--json")
    assert GH_TOKEN not in res.stdout + res.stderr
    assert PASSWORD not in res.stdout + res.stderr
    rows = [json.loads(line) for line in res.stdout.splitlines()]  # all JSON
    by_layer = {r["layer"]: r for r in rows}
    assert by_layer["regex"]["category"] == "secret"
    assert by_layer["regex"]["value"] == "ghp_" + "█" * 36
    assert by_layer["opf"]["value"] == "█" * len(PASSWORD)
    assert by_layer["opf"]["kind"] == "tool_result"


def test_show_values_prints_raw_with_warning(run_audit) -> None:
    res = run_audit("--json", "--show-values")
    assert GH_TOKEN in res.stdout
    assert PASSWORD in res.stdout
    assert "RAW SECRETS" in res.stderr


def test_category_flags(run_audit) -> None:
    res = run_audit("--json", "--categories", "account_number")
    assert [json.loads(x)["layer"] for x in res.stdout.splitlines()] == ["regex"]
    res = CliRunner().invoke(
        cli.cli, ["audit", "--categories", "a", "--all-categories"]
    )
    assert res.exit_code != 0


def test_mask_caps_long_values():
    v = "-----BEGIN " + "x" * 2000
    out = audit.mask(v)
    assert out == v[:4] + "█" * 10 + f" ({len(v)} chars)"
    assert "x" not in out


def test_walker_records_path_and_line(projects: Path) -> None:
    texts = list(audit.iter_texts(projects))
    first = texts[0]
    assert first.transcript.endswith("s1.jsonl")
    lines = Path(first.transcript).read_text().splitlines()
    assert GH_TOKEN in lines[first.line - 1]


def test_observer_sessions_skipped_by_default(tmp_path: Path) -> None:
    d = tmp_path / "projects" / "-obs"
    d.mkdir(parents=True)
    entry = _user("observer replay")
    entry["cwd"] = str(Path.home() / ".claude-mem" / "observer-sessions")
    (d / "o.jsonl").write_text(json.dumps(entry) + "\n")
    projects = tmp_path / "projects"
    assert list(audit.iter_texts(projects)) == []
    assert len(list(audit.iter_texts(projects, include_observers=True))) == 1


def test_second_copy_cut_at_snippet_edge_is_masked() -> None:
    v = "swordfish" + "Q" * 11  # 20 chars; snippet edge cuts the 2nd copy at 9
    r = Redactor()
    r._pipe = span_pipe(v, first_only=True)
    t = audit.Text("p", "", "s", "tool_result", "f", f"{v}{'x' * 30} {v}")
    out = audit.report(audit.scan_text(r, t), 1, 1, 5)
    out += audit.to_json_lines(audit.scan_text(r, t))
    assert not [v[k : k + 5] for k in range(len(v) - 4) if v[k : k + 5] in out]


def test_value_next_to_its_own_old_placeholder_is_found() -> None:
    old = _placeholder("secret", GH_TOKEN)  # an earlier session's redaction
    t = audit.Text("p", "", "s", "user_text", "f", f"was {old} now {GH_TOKEN}")
    (f,) = audit.scan_text(Redactor(), t)
    assert f.value == "ghp_" + "█" * 36


def test_unknown_category_rejected(run_audit, projects: Path) -> None:
    res = CliRunner().invoke(
        cli.cli, ["audit", "--projects-dir", str(projects), "--categories", "secrt"]
    )
    assert res.exit_code == 2
    assert "secrt" in res.output and "account_number" in res.output


def test_report_counts_distinct_values() -> None:
    f = audit.Finding("p", "", "s", "user_text", "a", "regex", "secret", 9, "v█", "")
    g = audit.Finding("p", "", "s2", "user_text", "b", "regex", "secret", 9, "v█", "")
    assert "2 findings (1 distinct values)" in audit.report([f, g], 2, 2, 5)


def test_text_after_system_reminder_is_scanned(tmp_path: Path) -> None:
    d = tmp_path / "projects" / "-x"
    d.mkdir(parents=True)
    entry = _user(f"<system-reminder>noise</system-reminder>\nuse {GH_TOKEN}")
    (d / "s.jsonl").write_text(json.dumps(entry) + "\n")
    (t,) = audit.iter_texts(tmp_path / "projects")
    assert "noise" not in t.text
    assert len(audit.scan_text(Redactor(), t)) == 1


def test_limit(run_audit, projects: Path) -> None:
    assert "1 texts" in run_audit("--limit", "1").stderr
    res = CliRunner().invoke(
        cli.cli, ["audit", "--projects-dir", str(projects), "--limit", "0"]
    )
    assert res.exit_code == 2


def test_neighbouring_findings_masked_not_placeholders() -> None:
    aws = "AKIA" + "Q" * 16
    t = audit.Text("p", "", "s", "tool_result", "f", f"GH={GH_TOKEN} AWS={aws}")
    findings = audit.scan_text(Redactor(), t)
    assert len(findings) == 2
    a, b = findings
    for f in findings:
        assert "REDACTED" not in f.snippet
        assert GH_TOKEN not in f.snippet and aws not in f.snippet
    assert a.value in a.snippet and b.value in b.snippet
    assert "AWS=AKIA" in a.snippet + b.snippet  # neighbour shown masked
