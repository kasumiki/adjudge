"""`adjudge doctor` — prove the environment is sound before spending a token.

Doctor makes zero LLM calls. It reports provider readiness, core health, and (informational)
which optional scanner binaries are present. It is the trust-establishing first command:
the user can confirm nothing is faked before any real run.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from adjudge import __version__
from adjudge.config import Config
from adjudge.errors import NoProviderConfigured
from adjudge.llm.service import resolve_provider
from adjudge.scan.runner import CURATED_TOOLS

# The scanners the opt-in `adjudge scan` mode can run. The analyze-first core needs none of
# these — it ingests output you already have.
OPTIONAL_SCANNERS = tuple(tool.binary for tool in CURATED_TOOLS.values())

MIN_PYTHON = (3, 11)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    required: bool = True


@dataclass
class DoctorReport:
    checks: list[Check] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        """True only if every *required* check passed."""
        return all(c.ok for c in self.checks if c.required)

    def add(self, name: str, ok: bool, detail: str, *, required: bool = True) -> None:
        self.checks.append(Check(name=name, ok=ok, detail=detail, required=required))


def run_doctor(config: Config | None = None) -> DoctorReport:
    """Run all environment checks and return a structured report (no LLM calls)."""
    config = config or Config.resolve()
    report = DoctorReport()

    # 1. Python version (required).
    py_ok = sys.version_info[:2] >= MIN_PYTHON
    report.add(
        "Python",
        py_ok,
        f"{sys.version_info.major}.{sys.version_info.minor} "
        f"({'>= ' if py_ok else 'needs >= '}{MIN_PYTHON[0]}.{MIN_PYTHON[1]})",
    )

    # 2. LLM provider (required for any triage run).
    try:
        spec = resolve_provider(config)
        report.add("Provider", True, f"{spec.provider} · model={spec.model}")
    except NoProviderConfigured as exc:
        report.add("Provider", False, str(exc))

    # 3. Core: a writable database location (required).
    db_ok, db_detail = _check_writable(config.db_path)
    report.add("Storage", db_ok, db_detail)

    # 4. Optional scanners (informational only — the core analyzes existing output).
    present = [t for t in OPTIONAL_SCANNERS if shutil.which(t)]
    missing = [t for t in OPTIONAL_SCANNERS if not shutil.which(t)]
    detail = f"present: {', '.join(present) or 'none'}"
    if missing:
        detail += f" · missing: {', '.join(missing)} (only needed for opt-in `adjudge scan`)"
    report.add("Scanners (optional)", True, detail, required=False)

    return report


def _check_writable(db_path: Path) -> tuple[bool, str]:
    target_dir = db_path.parent if db_path.parent.as_posix() else Path(".")
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target_dir, prefix=".adjudge-write-", delete=True):
            pass
        return True, f"writable · db={db_path}"
    except OSError as exc:
        return False, f"cannot write to {target_dir}: {exc}"


def version_line() -> str:
    return f"adjudge {__version__}"
