"""The ``adjudge`` command-line interface.

Commands: ``version``, ``init``, ``doctor``, ``triage`` (ingest → dedup → correlate → triage →
report), ``verify`` (active, scope-gated confirming requests), ``review`` (human override with
attribution), ``ask`` (NL Q&A over a run), ``scan`` (opt-in active scanning behind the safety
stack), and ``runs``. We deliberately do not expose commands that don't work yet (a README/CLI
should advertise nothing the code lacks).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from adjudge.config import Config
from adjudge.context import RunResult
from adjudge.doctor import DoctorReport, run_doctor, version_line
from adjudge.errors import AdjudgeError, NoProviderConfigured

_ENV_TEMPLATE = """\
# Adjudge configuration. Set ONE provider key (the analyze-first core needs nothing else).
# OPENAI_API_KEY=""
# ANTHROPIC_API_KEY=""
# GEMINI_API_KEY=""
# OPENROUTER_API_KEY=""

# Optional overrides (defaults shown):
# ADJUDGE_MODEL=""
# ADJUDGE_COST_CEILING_USD="5.0"
# ADJUDGE_DB_PATH="adjudge.db"
"""

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Adjudge — scanner output in, a defensible verdict out.",
)
console = Console()


@app.callback()
def _global_options(
    ctx: typer.Context,
    provider: str = typer.Option(
        None, "--provider", help="LLM provider name (openai/anthropic/...) or a base URL."
    ),
    model: str = typer.Option(None, "--model", help="Model string to use."),
    api_key_env: str = typer.Option(
        None, "--api-key-env", help="Name of the env var holding the API key (not the key itself)."
    ),
) -> None:
    ctx.obj = {"provider": provider, "model": model, "api_key_env": api_key_env}


@app.command()
def version() -> None:
    """Print the Adjudge version."""
    console.print(version_line())


@app.command()
def init(
    path: Path = typer.Option(Path(".env"), "--path", help="Where to write the env template."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing file."),
) -> None:
    """Create a starter .env file with provider-key placeholders."""
    if path.exists() and not force:
        console.print(f"[yellow]{path} already exists[/yellow] — pass --force to overwrite.")
        raise typer.Exit(1)
    path.write_text(_ENV_TEMPLATE)
    console.print(f"[green]Wrote {path}[/green]. Add one provider key, then run `adjudge doctor`.")


@app.command()
def doctor(ctx: typer.Context) -> None:
    """Check the environment (provider, storage, optional scanners). Makes no LLM calls."""
    config = Config.resolve(cli=ctx.obj or {})
    report = run_doctor(config)
    _print_report(report)
    raise typer.Exit(0 if report.ready else 1)


def _print_report(report: DoctorReport) -> None:
    table = Table(title="adjudge doctor", show_lines=False)
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail", overflow="fold")
    for check in report.checks:
        if check.ok:
            status = "[green]OK[/green]"
        elif check.required:
            status = "[red]FAIL[/red]"
        else:
            status = "[yellow]i[/yellow]"
        table.add_row(check.name, status, check.detail)
    console.print(table)
    if report.ready:
        console.print("[green]Core is READY.[/green]")
    else:
        console.print("[red]Not ready[/red] — resolve the FAIL rows above, then re-run.")


@app.command()
def triage(
    ctx: typer.Context,
    inputs: list[Path] = typer.Argument(..., help="Scanner output file(s), e.g. nuclei.jsonl."),
    output: list[Path] = typer.Option(
        None, "-o", "--output", help="Report path(s); format inferred from extension."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Ingest + dedup only; print a cost estimate, spend nothing."
    ),
) -> None:
    """Triage scanner output into a deduplicated, provenance-stamped report."""
    from adjudge.pipeline import run_triage
    from adjudge.reporting import render_report

    config = Config.resolve(cli=ctx.obj or {})
    now = datetime.now(UTC)

    def progress(stage: str, detail: str) -> None:
        console.print(f"[dim]·[/dim] [bold]{stage}[/bold] {detail}")

    if dry_run:
        model = _optional_model(config)
        result = run_triage(config, inputs, model=model, dry_run=True, now=now, progress=progress)
        _print_dry_run(result, model)
        return

    # A real run needs a provider (fail loud) and an LLM-backed judge.
    from adjudge.llm.service import resolve_provider
    from adjudge.triage.reasoner import LLMJudge

    spec = resolve_provider(config)  # raises NoProviderConfigured → exit 2
    from adjudge.llm.service import build_llm

    judge = LLMJudge(build_llm(spec))
    result = run_triage(
        config, inputs, judge=judge, model=spec.model, now=now, progress=progress
    )

    outputs = output or [Path("report.md"), Path("report.json")]
    for out in outputs:
        render_report(result.manifest, result.findings, out)
    _print_run_summary(result, outputs)


@app.command()
def verify(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="The run to verify (see `adjudge runs`)."),
    scope: list[str] = typer.Option(
        ..., "--scope", help="Authorized hosts/domains/CIDRs (required; verify sends traffic)."
    ),
    classes: list[str] = typer.Option(
        None, "--classes", help="Limit to verifier classes: header, port, reflected-xss."
    ),
    yes: bool = typer.Option(False, "--yes", help="Skip the consent prompt (for CI)."),
    output: list[Path] = typer.Option(None, "-o", "--output", help="Re-render report(s) after."),
) -> None:
    """Actively verify a run's findings with safe, in-scope confirming requests."""
    from adjudge.models import StageRecord
    from adjudge.reporting import render_report
    from adjudge.store import Store
    from adjudge.verify import ScopeGuard, run_verify
    from adjudge.verify.http import RealFetcher

    config = Config.resolve(cli=ctx.obj or {})
    store = Store(config.db_path)
    findings = store.get_findings(run_id)
    manifest = store.get_manifest(run_id)
    if not findings or manifest is None:
        console.print(f"[red]No run '{run_id}'[/red] (or it has no findings). Try `adjudge runs`.")
        raise typer.Exit(7)

    console.print(
        f"[yellow]Active verification[/yellow] will send requests to targets within scope: "
        f"[bold]{', '.join(scope)}[/bold] ({len(findings)} findings in {run_id})."
    )
    if not yes and not typer.confirm("Proceed?"):
        console.print("Aborted.")
        raise typer.Exit(1)

    guard = ScopeGuard(list(scope))
    fetcher = RealFetcher(guard, rate_limit_rps=config.rate_limit_rps)
    summary = run_verify(findings, guard, fetcher, classes=set(classes) if classes else None)

    manifest.stages.append(
        StageRecord(
            name="verify", status="done", ended_at=datetime.now(UTC),
            note=f"scope={','.join(scope)}; verified={summary.verified} "
            f"refuted={summary.refuted} could_not_verify={summary.could_not_verify}",
        )
    )
    store.save_run(manifest, findings)

    console.print(
        f"[green]verified {summary.verified}[/green] · refuted {summary.refuted} · "
        f"could-not-verify {summary.could_not_verify} · skipped {summary.skipped}"
    )
    for out in output or []:
        render_report(manifest, findings, out)
    if output:
        console.print("Wrote: " + ", ".join(str(o) for o in output))
    else:
        console.print("[dim]Verdicts saved. Re-render with `-o report.md` to refresh.[/dim]")


@app.command()
def review(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="The run to review."),
    set_: list[str] = typer.Option(
        None, "--set", help="Re-state a finding: <id-prefix|#index>=<confirmed|false_positive|...>."
    ),
    note: list[str] = typer.Option(
        None, "--note", help="Annotate a finding: <id-prefix|#index>=<text>."
    ),
    output: list[Path] = typer.Option(None, "-o", "--output", help="Re-render report(s) after."),
) -> None:
    """Apply human review to a run's findings (recorded with attribution in the manifest)."""
    from adjudge.reporting import render_report
    from adjudge.review import ReviewAction, apply_reviews
    from adjudge.store import Store

    config = Config.resolve(cli=ctx.obj or {})
    store = Store(config.db_path)
    findings = store.get_findings(run_id)
    manifest = store.get_manifest(run_id)
    if not findings or manifest is None:
        console.print(f"[red]No run '{run_id}'[/red]. Try `adjudge runs`.")
        raise typer.Exit(7)

    actions: list[ReviewAction] = []
    for item in set_ or []:
        sel, sep, state = item.partition("=")
        if not sep:
            console.print(f"[red]--set needs <id>=<state>[/red] (got '{item}').")
            raise typer.Exit(2)
        actions.append(ReviewAction(sel.strip(), state=state.strip()))
    for item in note or []:
        sel, sep, text = item.partition("=")
        if not sep:
            console.print(f"[red]--note needs <id>=<text>[/red] (got '{item}').")
            raise typer.Exit(2)
        actions.append(ReviewAction(sel.strip(), note=text))
    if not actions:
        console.print("Nothing to do. Use --set <id>=<state> and/or --note <id>=<text>.")
        raise typer.Exit(1)

    affected = apply_reviews(findings, manifest, actions, now=datetime.now(UTC))
    store.save_run(manifest, findings)
    console.print(f"[green]Updated {len(set(affected))} finding(s)[/green] by human review.")
    for out in output or []:
        render_report(manifest, findings, out)


@app.command()
def ask(
    ctx: typer.Context,
    run_id: str = typer.Argument(..., help="The run to ask about."),
    question: str = typer.Argument(..., help="Your question about the findings."),
) -> None:
    """Ask a natural-language question about a run's findings (answers cite finding ids)."""
    from adjudge.llm.accounting import CostAccountant
    from adjudge.llm.service import build_llm, resolve_provider
    from adjudge.qa import LLMAsker, answer_question, short_id
    from adjudge.store import Store

    config = Config.resolve(cli=ctx.obj or {})
    store = Store(config.db_path)
    findings = store.get_findings(run_id)
    if not findings:
        console.print(f"[red]No run '{run_id}'[/red]. Try `adjudge runs`.")
        raise typer.Exit(7)

    spec = resolve_provider(config)  # fail loud if no provider
    asker = LLMAsker(build_llm(spec))
    accountant = CostAccountant(config.cost_ceiling_usd, spec.model)
    answer = answer_question(findings, question, asker, accountant)

    console.print(answer.answer)
    by_id = {short_id(f): f for f in findings}
    if answer.cited_ids:
        console.print("\n[dim]Cited:[/dim]")
        for cid in answer.cited_ids:
            f = by_id.get(cid)
            if f:
                console.print(f"  [{cid}] {f.title} ({f.severity.value})")
    console.print(f"[dim]~${accountant.spent_usd:.4f} ({accountant.usage_source})[/dim]")


@app.command()
def scan(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="The authorized target to scan."),
    scope: list[str] = typer.Option(
        ..., "--scope", help="Authorized hosts/domains/CIDRs (required; scanning sends traffic)."
    ),
    tools: list[str] = typer.Option(["nuclei"], "--tools", help="Curated scanners: nuclei, httpx."),
    yes: bool = typer.Option(False, "--yes", help="Skip the consent prompt (for CI)."),
    output: list[Path] = typer.Option(None, "-o", "--output", help="Report path(s)."),
) -> None:
    """Run curated scanners against an authorized target, then triage their output."""
    import tempfile

    from adjudge.llm.service import build_llm, resolve_provider
    from adjudge.pipeline import run_triage
    from adjudge.reporting import render_report
    from adjudge.scan import RealScanRunner, run_scans
    from adjudge.triage.reasoner import LLMJudge
    from adjudge.verify import ScopeGuard

    config = Config.resolve(cli=ctx.obj or {})
    guard = ScopeGuard(list(scope))
    if not guard.is_in_scope(target):
        console.print(f"[red]Target {target} is out of scope[/red] for {', '.join(scope)}.")
        raise typer.Exit(6)
    spec = resolve_provider(config)  # triage needs an LLM; fail loud before scanning

    console.print(
        f"[yellow]Active scan[/yellow] will run [bold]{', '.join(tools)}[/bold] against "
        f"[bold]{target}[/bold] and send traffic. Scope: {', '.join(scope)}."
    )
    if not yes and not typer.confirm("Proceed?"):
        console.print("Aborted.")
        raise typer.Exit(1)

    with tempfile.TemporaryDirectory(prefix="adjudge-scan-") as workdir:
        files = run_scans(target, list(tools), RealScanRunner(), Path(workdir))
        if not files:
            console.print("[red]No scanner produced output.[/red]")
            raise typer.Exit(8)
        judge = LLMJudge(build_llm(spec))
        result = run_triage(
            config, files, judge=judge, model=spec.model, now=datetime.now(UTC),
            progress=lambda s, d: console.print(f"[dim]· {s}[/dim] {d}"),
        )  # ingestion reads the files before the tempdir is cleaned up
    outputs = output or [Path("report.md"), Path("report.json")]
    for out in outputs:
        render_report(result.manifest, result.findings, out)
    console.print(
        f"[green]scan+triage {result.run_id}[/green]: {len(result.findings)} findings · "
        f"~${result.manifest.cost_usd:.4f}"
    )
    console.print("Wrote: " + ", ".join(str(o) for o in outputs))


@app.command()
def runs(ctx: typer.Context) -> None:
    """List past triage runs stored locally."""
    from adjudge.store import Store

    config = Config.resolve(cli=ctx.obj or {})
    if not config.db_path.exists():
        console.print("No runs yet.")
        return
    table = Table(title="adjudge runs")
    table.add_column("Run")
    table.add_column("When")
    table.add_column("Findings", justify="right")
    table.add_column("Cost", justify="right")
    for m in Store(config.db_path).list_runs():
        when = m.started_at.isoformat(timespec="seconds") if m.started_at else "—"
        table.add_row(m.run_id, when, str(m.finding_count), f"${m.cost_usd:.4f}")
    console.print(table)


def _optional_model(config: Config) -> str | None:
    from adjudge.llm.service import resolve_provider

    try:
        return resolve_provider(config).model
    except NoProviderConfigured:
        return None


def _print_dry_run(result: RunResult, model: str | None) -> None:
    est = f"~${result.estimate_usd:.4f}" if result.estimate_usd is not None else "n/a"
    console.print(
        f"[green]dry run[/green]: {len(result.findings)} unique finding(s), "
        f"{result.malformed_total} malformed line(s) skipped."
    )
    console.print(f"Estimated triage cost ({model or 'unknown model'}): {est}. Nothing was spent.")


def _print_run_summary(result: RunResult, outputs: list[Path]) -> None:
    confirmed = sum(1 for f in result.findings if f.triage_state == "confirmed")
    fp = sum(1 for f in result.findings if f.triage_state == "false_positive")
    console.print(
        f"[green]run {result.run_id}[/green]: {len(result.findings)} unique · "
        f"{confirmed} kept · {fp} false positives · ~${result.manifest.cost_usd:.4f} "
        f"({result.manifest.usage_source})"
    )
    if result.incomplete:
        console.print(
            "[yellow]⚠ BUDGET STOPPED[/yellow] — partial results; report labeled incomplete."
        )
    console.print("Wrote: " + ", ".join(str(o) for o in outputs))


def main() -> None:
    """Console entry point: run the app and map any AdjudgeError to its exit code."""
    try:
        app()
    except AdjudgeError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise SystemExit(exc.exit_code) from exc
