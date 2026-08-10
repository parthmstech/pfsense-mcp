"""Config tests: env parsing, API key validation, auth precedence."""

import pytest

from pfsense_mcp.config import Config


def test_requires_some_auth(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.delenv("PFSENSE_API_KEY", raising=False)
    monkeypatch.delenv("PFSENSE_USERNAME", raising=False)
    monkeypatch.delenv("PFSENSE_PASSWORD", raising=False)
    with pytest.raises(ValueError, match="PFSENSE_API_KEY"):
        Config.from_env()


def test_api_key_with_space_separator_is_valid(monkeypatch):
    # '<client_id_hex> <client_secret>' — the internal space is required.
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "61646d696e 0123456789abcdef0123456789abcdef")
    cfg = Config.from_env()
    assert cfg.api_key == "61646d696e 0123456789abcdef0123456789abcdef"


def test_api_key_surrounding_whitespace_is_rejected(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", " 61646d696e 0123456789abcdef0123456789abcdef ")
    with pytest.raises(ValueError, match="no surrounding whitespace"):
        Config.from_env()


def test_api_key_newline_is_rejected(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "61646d696e\n0123456789abcdef0123456789abcdef")
    with pytest.raises(ValueError, match="no surrounding whitespace"):
        Config.from_env()


def test_api_key_takes_precedence_over_basic_auth(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "61646d696e 0123456789abcdef0123456789abcdef")
    monkeypatch.setenv("PFSENSE_USERNAME", "admin")
    monkeypatch.setenv("PFSENSE_PASSWORD", "secret")
    cfg = Config.from_env()
    assert cfg.api_key is not None
    # The client sends the API key, not Basic auth, when both are set.
    from pfsense_mcp.client import PfSenseClient

    client = PfSenseClient(cfg)
    assert client._headers["Authorization"] == "61646d696e 0123456789abcdef0123456789abcdef"
