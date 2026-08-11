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


def test_requires_url(monkeypatch):
    monkeypatch.delenv("PFSENSE_URL", raising=False)
    monkeypatch.setenv("PFSENSE_API_KEY", "0123456789abcdef0123456789abcdef")
    with pytest.raises(ValueError, match="PFSENSE_URL"):
        Config.from_env()


def test_api_key_single_opaque_string_is_valid(monkeypatch):
    # v2 keys are a single opaque string with no whitespace.
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "0123456789abcdef0123456789abcdef")
    cfg = Config.from_env()
    assert cfg.api_key == "0123456789abcdef0123456789abcdef"


def test_api_key_with_space_separator_is_rejected(monkeypatch):
    # v1's '<client_id_hex> <client_secret>' two-part format is no longer
    # valid — an embedded space must raise.
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "61646d696e 0123456789abcdef0123456789abcdef")
    with pytest.raises(ValueError, match="no whitespace"):
        Config.from_env()


def test_api_key_surrounding_whitespace_is_rejected(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", " 0123456789abcdef0123456789abcdef ")
    with pytest.raises(ValueError, match="no whitespace"):
        Config.from_env()


def test_api_key_newline_is_rejected(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "0123456789abcdef\n0123456789abcdef")
    with pytest.raises(ValueError, match="no whitespace"):
        Config.from_env()


def test_username_password_auth_from_env(monkeypatch):
    # Basic-auth fallback: username + password alone is still valid.
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.delenv("PFSENSE_API_KEY", raising=False)
    monkeypatch.setenv("PFSENSE_USERNAME", "admin")
    monkeypatch.setenv("PFSENSE_PASSWORD", "secret")
    cfg = Config.from_env()
    assert cfg.api_key is None
    assert cfg.username == "admin"
    assert cfg.password == "secret"


def test_api_key_takes_precedence_over_basic_auth(monkeypatch):
    monkeypatch.setenv("PFSENSE_URL", "https://127.0.0.1:8443")
    monkeypatch.setenv("PFSENSE_API_KEY", "0123456789abcdef0123456789abcdef")
    monkeypatch.setenv("PFSENSE_USERNAME", "admin")
    monkeypatch.setenv("PFSENSE_PASSWORD", "secret")
    cfg = Config.from_env()
    assert cfg.api_key is not None
    # The client sends the API key (X-API-Key), not Basic auth, when both
    # are set.
    from pfsense_mcp.client import PfSenseClient

    client = PfSenseClient(cfg)
    assert client._headers["X-API-Key"] == "0123456789abcdef0123456789abcdef"
    assert "Authorization" not in client._headers
