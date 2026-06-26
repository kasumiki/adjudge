"""Run-scoped persistence: runs never bleed together."""

from datetime import UTC, datetime

from adjudge.models import Finding, Provenance, RunManifest, Severity
from adjudge.store import Store


def _manifest(run_id):
    return RunManifest(
        run_id=run_id, engine_version="0.1.0", started_at=datetime.now(UTC), model="gpt-4o"
    )


def _finding(run_id, title, sev=Severity.LOW):
    return Finding(
        run_id=run_id, title=title, target="acme.com", severity=sev,
        provenance=[Provenance(source_tool="nuclei")],
    )


def test_save_and_get_round_trip(tmp_path):
    store = Store(tmp_path / "a.db")
    findings = [_finding("r1", "A"), _finding("r1", "B")]
    store.save_run(_manifest("r1"), findings)
    got = store.get_findings("r1")
    assert {f.title for f in got} == {"A", "B"}
    assert store.get_manifest("r1").run_id == "r1"


def test_runs_do_not_bleed(tmp_path):
    store = Store(tmp_path / "a.db")
    store.save_run(_manifest("r1"), [_finding("r1", "A")])
    store.save_run(_manifest("r2"), [_finding("r2", "B")])
    assert [f.title for f in store.get_findings("r1")] == ["A"]
    assert [f.title for f in store.get_findings("r2")] == ["B"]


def test_resave_replaces_findings(tmp_path):
    store = Store(tmp_path / "a.db")
    store.save_run(_manifest("r1"), [_finding("r1", "A"), _finding("r1", "B")])
    store.save_run(_manifest("r1"), [_finding("r1", "C")])  # idempotent re-save
    assert [f.title for f in store.get_findings("r1")] == ["C"]


def test_list_and_latest(tmp_path):
    store = Store(tmp_path / "a.db")
    store.save_run(_manifest("r1"), [])
    store.save_run(_manifest("r2"), [])
    assert {m.run_id for m in store.list_runs()} == {"r1", "r2"}
    assert store.latest_run_id() in {"r1", "r2"}
