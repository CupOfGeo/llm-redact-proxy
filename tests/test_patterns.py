"""TOKEN_PATTERNS regex-floor suite (ROADMAP testing backlog item 1).

Every positive token is CONSTRUCTED at runtime — no literal secret shapes
in source (they'd trip secret scanners, including this proxy itself).
"""

from __future__ import annotations

import json

import pytest

from redact_proxy.redactor import Redactor, _placeholder

# name -> synthetic token matching that pattern's grammar
POSITIVE = {
    "openai_anthropic": "sk-" + "a" * 24,
    "huggingface": "hf_" + "A" * 34,
    "aws_access_key": "AKIA" + "A" * 16,
    "aws_bedrock": "ABSK" + "A" * 100,
    "gcp_api_key": "AIza" + "a" * 35,
    "azure_ad_secret": "abc" + "8Q~" + "a" * 31,
    "digitalocean": "dop_v1_" + "a" * 64,
    "flyio": "fo1_" + "a" * 43,
    "heroku": "HRKU-AA" + "a" * 58,
    "github_classic": "ghp_" + "A" * 36,
    "github_fine_grained": "github_pat_" + "a" * 82,
    "gitlab": "glpat-" + "a" * 20,
    "slack_token": "xoxb-" + "a" * 12,
    "slack_app": "xapp-1-" + "ABC123" + "-45-" + "abc1",
    "slack_webhook": "hooks.slack.com/services/" + "T" * 44,
    "stripe": "sk_live_" + "a" * 24,
    "sendgrid": "SG." + "a" * 66,
    "twilio": "SK" + "a" * 32,
    "notion": "ntn_" + "1" * 11 + "a" * 35,
    "linear": "lin_api_" + "a" * 40,
    "postman": "PMAK-" + "a" * 24 + "-" + "a" * 34,
    "shopify": "shpat_" + "a" * 32,
    "npm": "npm_" + "a" * 36,
    "pypi": "pypi-AgEIcHlwaS5vcmc" + "a" * 50,
    "vault": "hvs." + "a" * 24,
    "terraform_cloud": "a" * 14 + ".atlasv1." + "a" * 60,
    "databricks": "dapi" + "a" * 32,
    "doppler": "dp.pt." + "a" * 43,
    "grafana_cloud": "glc_" + "a" * 32,
    "grafana_sa": "glsa_" + "a" * 32 + "_" + "a" * 8,
    "planetscale": "pscale_tkn_" + "a" * 32,
    "age": "AGE-SECRET-KEY-1" + "Q" * 58,
    "jwt": "ey" + "a" * 17 + "." + "ey" + "a" * 17 + "." + "a" * 10,
    "pem": "-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\n-----END PRIVATE KEY-----",
    "url_credentials": "https://user:hunter2@example.com/path",
}

# Ordinary text/code that must produce ZERO redactions.
NEGATIVE = [
    "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",  # git-ish sha
    "123e4567-e89b-12d3-a456-426614174000",  # uuid
    "https://example.com/path?q=1",  # url, no creds
    "user@example.com",
    "def redact(self, text: str) -> str:",
    'version = "0.1.0"; requires-python = ">=3.10"',
    "the eyes of the beholder went eyeing eyewear",  # ey... prose
    "AKIABCDEF",  # too-short prefix lookalike
    _placeholder("secret", "some-value"),  # our own placeholder: never re-matched
]


@pytest.fixture(scope="module")
def floor() -> Redactor:
    return Redactor()


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_positive(floor: Redactor, name: str) -> None:
    token = POSITIVE[name]
    out = floor.regex_redact(f"context before {token} context after")
    assert token not in out, f"{name}: token survived the regex floor"
    assert "REDACTED:secret:" in out, f"{name}: no placeholder emitted"


@pytest.mark.parametrize("text", NEGATIVE)
def test_negative(floor: Redactor, text: str) -> None:
    assert floor.regex_redact(text) == text


@pytest.mark.parametrize("escape", ["\\n", "\\t", "\\r"])
def test_match_after_json_escape_keeps_escape(floor: Redactor, escape: str) -> None:
    """Regression: over raw JSON the URL-credential pattern can start on the
    letter of an escape (`\\n` + `https://u:p@h`), leaving a dangling
    backslash — unparseable JSON, refused on every retry (2026-09-07)."""
    creds = "https://user:hunter2@example.com"
    raw = '{"content": "origin' + escape + creds + '/repo"}'
    out = floor.regex_redact(raw)
    parsed = json.loads(out)  # must still be valid JSON
    assert "hunter2" not in out
    assert parsed["content"].startswith(
        "origin" + escape.encode().decode("unicode_escape")
    )
    assert floor.restore(out) == raw  # round trip exact


def test_match_after_literal_backslash_is_not_an_escape(floor: Redactor) -> None:
    creds = "https://user:hunter2@example.com"
    raw = (
        '{"content": "C:\\\\' + creds + '"}'
    )  # `\\\\` on the wire = one literal backslash
    out = floor.regex_redact(raw)
    json.loads(out)
    assert "hunter2" not in out and out.count("\\\\") == 1
    assert floor.restore(out) == raw


SK_KEY = "sk-" + "ant-api03-" + "Ab1" * 12
SK = "s" + "k-"  # split: no literal key prefix glued to a word in this file


@pytest.mark.parametrize(
    "text",
    [
        "#the-ca" + SK + "and-the-key-gotchas",
        "ta" + SK + "list-and-subagent-notes",
        "di" + SK + "usage-report-for-the-nas",
        "ri" + SK + "assessment-for-the-rollout",
    ],
)
def test_sk_rule_skips_kebab_words_ending_in_sk(floor: Redactor, text: str) -> None:
    """Regression: without \\b the sk- rule matched inside kebab-case words
    (Markdown anchors like #the-cask-...) and redacted them."""
    assert floor.regex_redact(text) == text


@pytest.mark.parametrize(
    "template",
    [
        "KEY={k}",
        'key = "{k}"',
        "key='{k}'",
        "Authorization: Bearer {k}",
        "MY_KEY_{k}",  # glued to "_"
        "?key%3D{k}",  # URL-encoded "="
        "line one\\n{k}",  # raw JSON body: newline is backslash + n
        "col\\t{k}",
    ],
)
def test_sk_rule_still_matches_real_keys(floor: Redactor, template: str) -> None:
    out = floor.regex_redact(template.format(k=SK_KEY))
    assert SK_KEY not in out and "REDACTED:secret:" in out
