"""Doctor reports readiness honestly and never makes LLM calls."""

from adjudge.config import Config
from adjudge.doctor import run_doctor


def test_doctor_not_ready_without_provider(tmp_path):
    cfg = Config.resolve(cli={"db_path": str(tmp_path / "a.db")}, env={}, load_dotenv=False)
    report = run_doctor(cfg)
    assert report.ready is False
    provider = next(c for c in report.checks if c.name == "Provider")
    assert provider.ok is False


def test_doctor_ready_with_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    cfg = Config.resolve(cli={"db_path": str(tmp_path / "a.db")}, load_dotenv=False)
    report = run_doctor(cfg)
    assert report.ready is True


def test_doctor_scanner_check_is_optional(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    cfg = Config.resolve(cli={"db_path": str(tmp_path / "a.db")}, load_dotenv=False)
    report = run_doctor(cfg)
    scanners = next(c for c in report.checks if c.name.startswith("Scanners"))
    assert scanners.required is False
