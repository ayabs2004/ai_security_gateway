"""
Couche service : evaluate() + journalisation structurée + revalidation.

C'est le point d'entrée UNIQUE utilisé par l'API HTTP (/check) ET par l'agent
intégré (appel en processus, sans repasser par HTTP).
"""

import json
import logging
import time
from datetime import datetime

import config
import observability
from db.storage import log_event
from firewall.confirmations import PendingConfirmation
from firewall.destinations import has_external_recipient
from firewall.engine import evaluate
from firewall.models import ToolRequest, FirewallResponse, Decision
from firewall.policies import POLICIES

logger = logging.getLogger("gateway.decision")

# Horloge injectable (tests, simulations). None = heure réelle du serveur.
# Jamais alimentée par le client : voir firewall/velocity.py.
_clock = None


def set_clock(clock) -> None:
    """clock : callable() -> datetime, ou None pour revenir à l'heure réelle."""
    global _clock
    _clock = clock


def _is_external(request: ToolRequest) -> bool:
    policy = POLICIES.get(request.tool_name, {})
    candidates = [request.destination, request.arguments.get(policy.get("destination_arg", ""))]
    return any(has_external_recipient(str(c)) for c in candidates if c)


def _persist(request: ToolRequest, response: FirewallResponse, decision_label: str | None = None) -> None:
    label = decision_label or response.decision.value
    try:
        log_event(
            user_id=request.user_id, agent_id=request.agent_id, tool_name=request.tool_name,
            decision=label, risk_level=response.risk_level.value, reason=response.reason,
            rule_triggered=response.rule_triggered, request_id=response.request_id,
            user_role=request.user_role, risk_score=response.risk_score,
            signals=[s.model_dump() for s in response.signals], latency_ms=response.latency_ms,
            external_dest=_is_external(request), monitored=response.monitored,
            trace_id=response.trace_id, model_versions=response.model_versions,
        )
    except Exception:  # la journalisation ne doit jamais changer la décision de sécurité
        logger.exception("échec de l'écriture de l'événement en base")


def correlate_incidents(user_id: str) -> None:
    """BLOCK / CONFIRM / quarantaine -> moteur d'incidents (analyst/correlation.py).

    Appelé APRÈS que la décision est prise et journalisée. Ne lève jamais : une panne du moteur
    d'incidents ne doit ni changer une décision de sécurité, ni (via le fail-closed de
    InProcessGateway) transformer un ALLOW en refus.
    """
    if not config.INCIDENT_CORRELATION:
        return
    try:
        from analyst.correlation import correlate_user
        correlate_user(user_id)
    except Exception:
        logger.exception("échec de la corrélation d'incidents pour %s", user_id)


def _ctx() -> dict:
    """Champs d'observabilité communs aux événements hors /check (quarantaine, message refusé...)."""
    return {"trace_id": observability.current_trace_id(), "model_versions": observability.model_versions()}


def log_quarantine(user_id: str, user_role: str, tool_name: str, reason: str, score: int | None) -> None:
    """Résultat d'outil mis en quarantaine (injection indirecte) : persisté puis corrélé."""
    try:
        log_event(user_id=user_id, agent_id="tool_output", tool_name=tool_name, decision="QUARANTINED",
                  risk_level="HIGH", reason=reason, rule_triggered="indirect_prompt_injection",
                  user_role=user_role, risk_score=score, **_ctx())
    except Exception:
        logger.exception("échec de l'écriture de la quarantaine en base")
    correlate_incidents(user_id)


def log_user_input_block(user_id: str, user_role: str, reason: str, score: int | None) -> None:
    """Message utilisateur refusé pour injection de prompt : persisté puis corrélé."""
    try:
        log_event(user_id, "chat", "user_input", "BLOCK", "HIGH", reason, "prompt_injection_user_input",
                  user_role=user_role, risk_score=score, **_ctx())
    except Exception:
        logger.exception("échec de l'écriture du message bloqué en base")
    correlate_incidents(user_id)


def check(request: ToolRequest, now: datetime | None = None) -> FirewallResponse:
    start = time.perf_counter()
    if now is None and _clock is not None:
        now = _clock()
    response = evaluate(request, now=now)
    response.request_id = observability.new_id()
    response.trace_id = observability.current_trace_id() or response.request_id
    response.model_versions = observability.model_versions()
    response.latency_ms = round((time.perf_counter() - start) * 1000, 2)

    _persist(request, response)
    if response.decision != Decision.ALLOW or response.monitored:
        correlate_incidents(request.user_id)
    logger.info(json.dumps({
        "request_id": response.request_id, "trace_id": response.trace_id, "user": request.user_id, "role": request.user_role,
        "tool": request.tool_name, "decision": response.decision.value,
        "risk_score": response.risk_score, "reasons": [s.signal for s in response.signals],
        "latency_ms": response.latency_ms, "model_versions": response.model_versions,
    }, ensure_ascii=False))
    return response


def revalidate(pending: PendingConfirmation, current_role: str) -> FirewallResponse:
    """Repasse les règles statiques au moment de l'approbation (le rôle a pu changer,
    la destination est figée dans la confirmation). Ne touche pas aux compteurs."""
    request = ToolRequest(
        user_id=pending.user_id, agent_id="confirmation", tool_name=pending.tool,
        arguments=pending.arguments, user_role=current_role, destination=pending.destination,
        session_id=pending.session_id,
    )
    return evaluate(request, static_only=True)


def log_resolution(pending: PendingConfirmation, approved: bool, executed: bool, reason: str) -> None:
    """Journalise l'issue d'une confirmation (CONFIRMED / CANCELLED / REVALIDATION_BLOCKED)."""
    label = "CONFIRMED" if approved and executed else ("CANCELLED" if not approved else "BLOCK")
    try:
        log_event(
            user_id=pending.user_id, agent_id="confirmation", tool_name=pending.tool,
            decision=label, risk_level=pending.risk_level, reason=reason,
            rule_triggered=pending.rule_triggered, user_role=pending.user_role,
            risk_score=pending.risk_score,
            external_dest=has_external_recipient(pending.destination),
        )
    except Exception:
        logger.exception("échec de l'écriture de la résolution en base")
    correlate_incidents(pending.user_id)
