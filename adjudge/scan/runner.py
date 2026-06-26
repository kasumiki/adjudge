"""Curated scanner tools and execution. The LLM never selects tools — the user does."""

from __future__ import annotations

import logging
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from adjudge.errors import AdjudgeError

logger = logging.getLogger("adjudge.scan")


class ScanError(AdjudgeError):
    exit_code = 8


@dataclass(frozen=True)
class ScanTool:
    name: str
    binary: str
    build: Callable[[str, Path], list[str]]  # (target, outfile) -> argv (no shell)


# A deliberately small, JSON-emitting set. Output flows straight into the JSON ingest adapters.
CURATED_TOOLS: dict[str, ScanTool] = {
    "nuclei": ScanTool(
        "nuclei", "nuclei",
        lambda t, o: ["nuclei", "-u", t, "-jsonl", "-silent", "-o", str(o)],
    ),
    "httpx": ScanTool(
        "httpx", "httpx",
        lambda t, o: ["httpx", "-u", t, "-json", "-silent", "-o", str(o)],
    ),
}


@runtime_checkable
class ScanRunner(Protocol):
    def run(self, tool: ScanTool, target: str, outfile: Path, timeout: float) -> Path: ...


class RealScanRunner:
    """Executes a curated scanner as a subprocess (argument list — never a shell string)."""

    def run(self, tool: ScanTool, target: str, outfile: Path, timeout: float = 600.0) -> Path:
        if not shutil.which(tool.binary):
            raise ScanError(f"scanner '{tool.binary}' not found on PATH")
        try:
            cp = subprocess.run(tool.build(target, outfile), timeout=timeout, capture_output=True)
        except subprocess.TimeoutExpired as exc:
            raise ScanError(f"{tool.name} timed out after {timeout}s") from exc
        if cp.returncode != 0:  # surface a noisy/errored scan rather than hiding it
            tail = (cp.stderr or b"")[-300:].decode("utf-8", "replace").strip()
            logger.warning("%s exited %d: %s", tool.name, cp.returncode, tail)
        return outfile


def run_scans(
    target: str, tool_names: list[str], runner: ScanRunner, workdir: Path, *, timeout: float = 600.0
) -> list[Path]:
    """Run the named curated tools against the target; return the non-empty output files."""
    unknown = [n for n in tool_names if n not in CURATED_TOOLS]
    if unknown:
        raise ScanError(
            f"unknown tool(s): {', '.join(unknown)}. Available: {', '.join(CURATED_TOOLS)}"
        )
    workdir.mkdir(parents=True, exist_ok=True)
    outputs: list[Path] = []
    for name in tool_names:
        tool = CURATED_TOOLS[name]
        outfile = workdir / f"{name}.jsonl"
        runner.run(tool, target, outfile, timeout)
        if outfile.exists() and outfile.stat().st_size > 0:
            outputs.append(outfile)
    return outputs
