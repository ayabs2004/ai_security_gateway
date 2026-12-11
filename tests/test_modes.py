"""GATEWAY_MODE : demo = configuration simplifiée ; production = configuration stricte (échec fermé)."""
import json

import pytest

import config
from firewall import auth

KEYS = json.dumps({"k" * 24: {"user_id": "alice", "role": "manager"}})


@pytest.mark.parametrize("env,expected", [
    ({}, "demo"),                                                   # rien de configuré : démo (comportement historique)
    ({"GATEWAY_API_KEYS": KEYS}, "production"),                     # des vraies clés : production
    ({"GATEWAY_MODE": "demo"}, "demo"),
    ({"GATEWAY_MODE": "PRODUCTION"}, "production"),                 # insensible à la casse
    ({"GATEWAY_MODE": "demo", "GATEWAY_API_KEYS": KEYS}, "demo"),   # le mode explicite gagne
    ({"GATEWAY_DEMO_MODE": "0"}, "production"),                     # ancien réglage, toujours respecté
    ({"GATEWAY_DEMO_MODE": "1", "GATEWAY_API_KEYS": KEYS}, "demo"),
])
def test_resolve_mode(env, expected):
    assert config.resolve_mode(env) == expected


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError, match="GATEWAY_MODE invalide"):
        config.resolve_mode({"GATEWAY_MODE": "staging"})


def test_demo_mode_uses_demo_accounts(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    monkeypatch.delenv("GATEWAY_API_KEYS", raising=False)
    auth.reload_registry()
    assert auth.authenticate("demo-admin-01").role == "admin"


def test_production_refuses_to_start_without_keys(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", False)
    monkeypatch.delenv("GATEWAY_API_KEYS", raising=False)
    with pytest.raises(RuntimeError, match="exige GATEWAY_API_KEYS"):
        auth.reload_registry()


def test_production_has_no_demo_accounts_and_accepts_real_keys(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", False)
    monkeypatch.setenv("GATEWAY_API_KEYS", KEYS)
    auth.reload_registry()
    assert auth.authenticate("demo-admin-01") is None               # la clé publique ne marche plus
    assert auth.authenticate("k" * 24).user_id == "alice"
    monkeypatch.setattr(config, "DEMO_MODE", True)                   # remet l'état global pour les autres tests
    monkeypatch.delenv("GATEWAY_API_KEYS")
    auth.reload_registry()


def test_production_rejects_short_keys(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", False)
    monkeypatch.setenv("GATEWAY_API_KEYS", json.dumps({"short": {"user_id": "a", "role": "admin"}}))
    with pytest.raises(ValueError, match="trop courte"):
        auth.reload_registry()
    monkeypatch.setattr(config, "DEMO_MODE", True)
    monkeypatch.delenv("GATEWAY_API_KEYS")
    auth.reload_registry()
