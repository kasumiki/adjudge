"""Renderer protocol and shared report helpers."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol, runtime_checkable

from adjudge.models import Finding, RunManifest, Severity, VerificationStatus

_BACKTICK_RUN = re.compile(r"`+")
_INLINE_ESCAPE = str.maketrans(
    {"`": "\\`", "|": "\\|", "<": "&lt;", ">": "&gt;", "[": "\\[", "]": "\\]", "!": "\\!"}
)


def md_inline(text: object) -> str:
    """Make untrusted text safe for inline Markdown: collapse newlines, escape structure.

    Untrusted scanner output goes into report headings/bullets/cells; without this a crafted
    title could inject fake headings, list items, table cells, or links into the trust
    artifact. Collapsing whitespace removes multi-line breakout; escaping handles inline markup.
    """
    s = " ".join(str(text).split())
    s = s.translate(_INLINE_ESCAPE)
    # Escape a leading structural character so it can't start a heading/list/quote.
    if s[:1] in {"#", "-", "+", ">", "*", "="}:
        s = "\\" + s
    return s


def fenced(text: str) -> str:
    """Wrap untrusted text in a code fence longer than any backtick run it contains.

    A fixed ``` fence is trivially broken out of with backticks + newlines; sizing the fence
    to exceed the longest run in the content makes breakout impossible.
    """
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(text)), default=0)
    bar = "`" * max(3, longest + 1)
    return f"{bar}\n{text}\n{bar}"


@runtime_checkable
class Renderer(Protocol):
    ext: str

    def render(self, manifest: RunManifest, findings: list[Finding], out: Path) -> None: ...


def confidence_label(finding: Finding) -> str:
    """The single honest confidence label shown on every finding."""
    if finding.verification is VerificationStatus.VERIFIED:
        return "TOOL-CONFIRMED"
    if finding.verification is VerificationStatus.COULD_NOT_VERIFY:
        return "COULD-NOT-VERIFY"
    if finding.triage_state == "false_positive":
        return "FALSE-POSITIVE"
    return "AI-INFERRED"


def is_needs_review(finding: Finding) -> bool:
    return finding.triage_state in ("new", "needs_review") or (
        finding.verification is VerificationStatus.COULD_NOT_VERIFY
    )


def categorize(findings: list[Finding]) -> tuple[list[Finding], list[Finding], list[Finding]]:
    """Split into (reported, needs_review, false_positives), each severity-sorted."""
    reported, needs_review, false_pos = [], [], []
    for f in findings:
        if f.triage_state == "false_positive":
            false_pos.append(f)
        elif is_needs_review(f):
            needs_review.append(f)
        else:
            reported.append(f)
    key = lambda f: f.severity.rank  # noqa: E731
    return (
        sorted(reported, key=key, reverse=True),
        sorted(needs_review, key=key, reverse=True),
        false_pos,
    )


def severity_counts(findings: list[Finding]) -> dict[Severity, int]:
    counts = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    return counts
