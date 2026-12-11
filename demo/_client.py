"""Aide commune aux scripts de démo HTTP : récupère la clé API d'un compte de démo."""

import requests

GATEWAY_URL = "http://localhost:8000"


def api_key_for(user_id: str, base_url: str = GATEWAY_URL) -> str:
    """Clé d'un compte de démonstration (GET /demo/personas, mode démo uniquement)."""
    personas = requests.get(f"{base_url}/demo/personas", timeout=3).json()
    for p in personas:
        if p["user_id"] == user_id:
            return p["api_key"]
    raise KeyError(f"Compte de démo inconnu : {user_id}")


def headers_for(user_id: str, base_url: str = GATEWAY_URL) -> dict:
    return {"X-API-Key": api_key_for(user_id, base_url)}
