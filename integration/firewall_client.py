"""
Clients du Gateway pour un agent. Deux implémentations, même interface :

  * InProcessGateway : appelle directement firewall.service (agent hébergé dans
    le même processus que l'API, ex. /chat). Évite qu'une requête HTTP /chat
    rappelle le même serveur en HTTP (source de timeouts et d'interblocages).
  * HttpGateway      : pour un agent externe. S'authentifie avec une clé API ;
    l'identité et le rôle sont ceux de la clé, pas ceux annoncés par l'agent.

Les DEUX sont fail-closed : si le Gateway est injoignable ou répond une erreur,
l'action est refusée (jamais exécutée "par défaut").
"""

import os

import requests

DEFAULT_TIMEOUT_SECONDS = 5


class BlockedByFirewall(Exception):
    """Levée quand le Gateway refuse l'action (ou est injoignable : fail-closed)."""
    def __init__(self, reason: str, risk_level: str, decision: dict | None = None):
        self.reason = reason
        self.risk_level = risk_level
        self.decision = decision or {}
        super().__init__(f"[{risk_level}] {reason}")


class InProcessGateway:
    def check(self, session, tool_name: str, arguments: dict, destination: str | None = None) -> dict:
        from firewall.models import ToolRequest, Decision
        from firewall import service

        try:
            response = service.check(ToolRequest(
                user_id=session.user_id, agent_id=session.agent_id, tool_name=tool_name,
                arguments=arguments, user_role=session.role, destination=destination,
                session_id=session.session_id,
            ))
        except Exception as exc:  # fail-closed
            raise BlockedByFirewall(f"Gateway en erreur, action refusée par sécurité ({exc}).", "HIGH")
        decision = response.model_dump(mode="json")
        if response.decision == Decision.BLOCK:
            raise BlockedByFirewall(response.reason, response.risk_level.value, decision)
        return decision


class HttpGateway:
    def __init__(self, base_url: str | None = None, api_key: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT_SECONDS):
        self.base_url = (base_url or os.environ.get("GATEWAY_URL", "http://localhost:8000")).rstrip("/")
        self.api_key = api_key or os.environ.get("GATEWAY_API_KEY", "")
        self.timeout = timeout

    def check(self, session, tool_name: str, arguments: dict, destination: str | None = None) -> dict:
        try:
            response = requests.post(
                f"{self.base_url}/check",
                headers={"X-API-Key": self.api_key},
                json={"agent_id": session.agent_id, "tool_name": tool_name, "arguments": arguments,
                      "destination": destination, "session_id": session.session_id},
                timeout=self.timeout,
            )
            response.raise_for_status()
            decision = response.json()
        except Exception as exc:  # réseau, timeout, 401, 5xx... -> fail-closed
            raise BlockedByFirewall(f"Gateway injoignable ou en erreur, action refusée par sécurité ({exc}).", "HIGH")
        if decision["decision"] == "BLOCK":
            raise BlockedByFirewall(decision["reason"], decision["risk_level"], decision)
        return decision


# Passerelle utilisée par les outils. Par défaut : en processus. Un agent
# externe appelle `set_gateway(HttpGateway(...))`.
_gateway = InProcessGateway()


def set_gateway(gateway) -> None:
    global _gateway
    _gateway = gateway


def get_gateway():
    return _gateway


def check_with_firewall(session, tool_name: str, arguments: dict, destination: str | None = None) -> dict:
    return _gateway.check(session, tool_name, arguments, destination)
