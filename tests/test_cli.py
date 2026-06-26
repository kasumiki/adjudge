"""The CLI entry point maps typed errors to their exit codes (fail-loud at the boundary)."""

import pytest

import adjudge.cli as climod
from adjudge.errors import NoProviderConfigured


def test_main_maps_adjudge_error_to_exit_code(monkeypatch):
    def boom() -> None:
        raise NoProviderConfigured()

    monkeypatch.setattr(climod, "app", boom)
    with pytest.raises(SystemExit) as excinfo:
        climod.main()
    assert excinfo.value.code == 2  # NoProviderConfigured.exit_code
