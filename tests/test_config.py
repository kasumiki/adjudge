"""Config precedence: CLI > env > .env > default."""

from pathlib import Path

from adjudge.config import DEFAULT_COST_CEILING_USD, Config


def test_defaults_when_nothing_set():
    cfg = Config.resolve(cli={}, env={}, load_dotenv=False)
    assert cfg.provider is None
    assert cfg.cost_ceiling_usd == DEFAULT_COST_CEILING_USD
    assert cfg.verify_mode == "off"
    assert cfg.scope == ()


def test_env_overrides_default():
    env = {
        "ADJUDGE_PROVIDER": "openai",
        "ADJUDGE_MODEL": "gpt-4o",
        "ADJUDGE_COST_CEILING_USD": "2.5",
    }
    cfg = Config.resolve(cli={}, env=env, load_dotenv=False)
    assert cfg.provider == "openai"
    assert cfg.model == "gpt-4o"
    assert cfg.cost_ceiling_usd == 2.5


def test_cli_overrides_env():
    env = {"ADJUDGE_PROVIDER": "openai", "ADJUDGE_MODEL": "gpt-4o"}
    cfg = Config.resolve(cli={"provider": "anthropic"}, env=env, load_dotenv=False)
    assert cfg.provider == "anthropic"
    # model falls through to env since CLI did not set it
    assert cfg.model == "gpt-4o"


def test_none_cli_values_do_not_override():
    env = {"ADJUDGE_PROVIDER": "openai"}
    cfg = Config.resolve(cli={"provider": None}, env=env, load_dotenv=False)
    assert cfg.provider == "openai"


def test_scope_parsed_from_csv():
    cfg = Config.resolve(cli={}, env={"ADJUDGE_SCOPE": "acme.com, 10.0.0.0/8"}, load_dotenv=False)
    assert cfg.scope == ("acme.com", "10.0.0.0/8")


def test_db_path_is_path():
    cfg = Config.resolve(cli={"db_path": "/tmp/x.db"}, env={}, load_dotenv=False)
    assert cfg.db_path == Path("/tmp/x.db")


def test_dotenv_is_loaded_when_requested(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("ADJUDGE_MODEL=from-dotenv\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ADJUDGE_MODEL", raising=False)
    cfg = Config.resolve(cli={}, load_dotenv=True)
    assert cfg.model == "from-dotenv"


def test_process_env_overrides_dotenv(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text("ADJUDGE_MODEL=from-dotenv\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ADJUDGE_MODEL", "from-process-env")
    cfg = Config.resolve(cli={}, load_dotenv=True)
    assert cfg.model == "from-process-env"
