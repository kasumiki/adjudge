"""Run-scoped persistence. Every query filters by run_id — runs never bleed together.

This replaces the original tool's unscoped ``get_all_findings()`` (the cause of reports
aggregating every historical run into one document).
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine, delete, select
from sqlalchemy.orm import Session

from adjudge.models import Finding, RunManifest
from adjudge.store.schema import Base, FindingRow, RunRow


class Store:
    """A thin SQLite-backed repository for runs and findings."""

    def __init__(self, db_path: Path | str) -> None:
        self.engine = create_engine(f"sqlite:///{db_path}")
        Base.metadata.create_all(self.engine)

    def save_run(self, manifest: RunManifest, findings: list[Finding]) -> None:
        """Persist (or replace) a run and its findings, scoped to manifest.run_id."""
        created = manifest.started_at.isoformat() if manifest.started_at else ""
        with Session(self.engine) as session:
            session.execute(delete(FindingRow).where(FindingRow.run_id == manifest.run_id))
            session.merge(
                RunRow(
                    run_id=manifest.run_id,
                    created_at=created,
                    manifest_json=manifest.model_dump_json(),
                    finding_count=len(findings),
                )
            )
            for finding in findings:
                session.add(
                    FindingRow(
                        run_id=manifest.run_id,
                        severity=finding.severity.value,
                        triage_state=finding.triage_state,
                        finding_json=finding.model_dump_json(),
                    )
                )
            session.commit()

    def get_findings(self, run_id: str) -> list[Finding]:
        with Session(self.engine) as session:
            rows = session.scalars(
                select(FindingRow).where(FindingRow.run_id == run_id).order_by(FindingRow.id)
            ).all()
            return [Finding.model_validate_json(r.finding_json) for r in rows]

    def get_manifest(self, run_id: str) -> RunManifest | None:
        with Session(self.engine) as session:
            row = session.get(RunRow, run_id)
            return RunManifest.model_validate_json(row.manifest_json) if row else None

    def list_runs(self) -> list[RunManifest]:
        with Session(self.engine) as session:
            # run_id is a deterministic tiebreaker when timestamps are equal or empty.
            rows = session.scalars(
                select(RunRow).order_by(RunRow.created_at.desc(), RunRow.run_id.desc())
            ).all()
            return [RunManifest.model_validate_json(r.manifest_json) for r in rows]

    def latest_run_id(self) -> str | None:
        with Session(self.engine) as session:
            row = session.scalars(
                select(RunRow).order_by(RunRow.created_at.desc(), RunRow.run_id.desc()).limit(1)
            ).first()
            return row.run_id if row else None
