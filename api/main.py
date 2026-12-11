"""
API du AI Security Gateway.

Lancer avec :
    uvicorn api.main:app --port 8000

Puis : http://localhost:8000/docs (API) et http://localhost:8000/dashboard/ (front).

Sécurité de l'API (par rapport à la v1) :
  * Toutes les routes sensibles exigent une clé API (X-API-Key) ; le rôle vient de
    la clé, jamais du corps de la requête.
  * /events, /stats, /incidents, /dlp-events, /analyze-logs : rôle manager minimum.
    /admin/retrain : admin.
  * Les sessions de chat appartiennent à l'utilisateur qui les a créées.
  * CORS restreint (le dashboard est servi par l'API elle-même : same-origin).
"""
from integration.llm_text import content_to_text
import json
import logging
import os
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

# Permet de lancer "uvicorn api.main:app" depuis la racine du projet
sys.path.append(str(Path(__file__).parent.parent))

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import config
import observability
from api import chat_sessions
from firewall import confirmations, redis_client, service
from firewall.velocity import state as velocity_state
from firewall.anomaly import detector
from firewall import auth
from firewall.auth import Principal, get_principal, require_role, DEMO_ACCOUNTS
from firewall.confirmations import ConfirmationError
from firewall.models import CheckRequest, ToolRequest, FirewallResponse
from dlp.models import ScanRequest, ScanResponse
from dlp.engine import scan as dlp_scan
from dlp.detector import warm_up as warm_up_dlp, pii_available
from security import injection_classifier
from security.prompt_injection import detect_prompt_injection
from analyst.models import LogBatch, Incident
from analyst.engine import analyze_logs
from analyst.log_generator import KNOWN_IPS
from analyst.correlation import correlate_all
from db import storage
from db.storage import (
    init_db, get_recent_events, get_stats, log_dlp_event, get_recent_dlp_events,
    log_incident, get_recent_incidents, get_training_events,
)

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("gateway.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Tout ce qui est lent est chargé UNE FOIS, au démarrage, pas dans la première requête.

    Cause classique des timeouts côté agent : le premier appel qui déclenche le
    chargement de spaCy/Presidio (~4 s mesurées) dépasse le délai du client.
    """
    t0 = time.perf_counter()
    auth.reload_registry()   # mode production sans clés : le démarrage échoue ICI (fail closed), pas à la première requête
    init_db()
    pii = warm_up_dlp()
    injection_classifier.warm_up()
    users = detector.retrain(get_training_events())
    logger.info(json.dumps({
        "event": "startup", "pii_scan": pii, "anomaly_profiles": len(users),
        "model_versions": observability.model_versions(),
        "mode": config.MODE, "demo_mode": config.DEMO_MODE, "warmup_s": round(time.perf_counter() - t0, 2),
    }))
    if config.DEMO_MODE and os.environ.get("GATEWAY_SIMULATED_HOUR"):
        # Démo uniquement : fige l'heure du serveur (ex. 10 = heure ouvrée) pour que les démos
        # donnent le même résultat à toute heure. Ignoré hors mode démo.
        from datetime import datetime
        hour = int(os.environ["GATEWAY_SIMULATED_HOUR"])
        service.set_clock(lambda: datetime.now(config.get_timezone()).replace(hour=hour))
        logger.warning("HEURE SIMULÉE : le Gateway croit qu'il est %02d h (démo).", hour)
    if config.DEMO_MODE:
        logger.warning("MODE DÉMO actif : /demo/personas expose des clés API publiques. "
                       "Hors démo : GATEWAY_MODE=production + GATEWAY_API_KEYS.")
    yield


app = FastAPI(
    title="AI Security Gateway",
    description="Firewall pour agents IA — vérifie chaque appel d'outil avant exécution.",
    version=observability.GATEWAY_VERSION,
    lifespan=lifespan,
)

if config.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware, allow_origins=config.CORS_ORIGINS,
        allow_methods=["GET", "POST"], allow_headers=["X-API-Key", "Content-Type"],
    )


@app.exception_handler(chat_sessions.SessionBusy)
async def _session_busy(request: Request, exc: chat_sessions.SessionBusy):
    return JSONResponse(status_code=409, content={"detail": str(exc)})


try:   # Redis est optionnel : le handler n'existe que si la bibliothèque est installée
    import redis as _redis

    @app.exception_handler(_redis.RedisError)
    async def _shared_state_down(request: Request, exc: Exception):
        # ÉCHEC FERMÉ : confirmations et sessions n'ont pas de repli local, l'action n'est pas exécutée.
        logger.error("état partagé (Redis) indisponible : %s", exc)
        return JSONResponse(status_code=503, content={"detail": "État partagé (Redis) indisponible : action non exécutée."})
except ImportError:
    pass


@app.middleware("http")
async def request_id_header(request: Request, call_next):
    """Un identifiant de trace par requête HTTP : renvoyé dans X-Request-ID ET journalisé
    (champ `trace_id`) avec chaque décision prise pendant la requête."""
    trace_id = observability.accept_or_new(request.headers.get("X-Request-ID"))
    token = observability.set_trace_id(trace_id)
    try:
        response = await call_next(request)
    finally:
        observability.reset_trace_id(token)
    response.headers["X-Request-ID"] = trace_id
    return response


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

@app.post("/check", response_model=FirewallResponse)
def check_tool_call(request: CheckRequest, principal: Principal = Depends(get_principal)) -> FirewallResponse:
    """Un agent envoie l'appel d'outil qu'il s'apprête à exécuter et reçoit
    ALLOW / BLOCK / CONFIRM + score de risque + liste des signaux.
    Identité et rôle : ceux de la clé API."""
    return service.check(ToolRequest(
        user_id=principal.user_id, user_role=principal.role, agent_id=request.agent_id,
        tool_name=request.tool_name, arguments=request.arguments,
        destination=request.destination, session_id=request.session_id,
    ))


# ---------------------------------------------------------------------------
# DLP + secrets + injection
# ---------------------------------------------------------------------------

@app.post("/scan", response_model=ScanResponse)
def scan_content(request: ScanRequest, principal: Principal = Depends(get_principal)) -> ScanResponse:
    """Scan d'un contenu avant envoi à un LLM : secrets (BLOCK), puis PII (ALLOW/SANITIZE/BLOCK)."""
    response = dlp_scan(request)
    log_dlp_event(
        user_id=principal.user_id, destination=request.destination,
        total_entities=response.total_entities + len(response.secrets_found),
        sensitivity_score=response.sensitivity_score, action=response.action.value,
        reason=response.reason,
    )
    return response


class InputScanRequest(BaseModel):
    content: str


@app.post("/scan-input")
def scan_untrusted_input(request: InputScanRequest, principal: Principal = Depends(get_principal)) -> dict:
    """Détecte une tentative de prompt injection dans un contenu non fiable
    (document, email, page web...) AVANT de le donner à l'agent."""
    result = detect_prompt_injection(request.content)
    return {"score": result.score, "verdict": result.verdict, "matched_rules": result.matched_rules,
            "rules_score": result.rules_score, "ml_probability": result.ml_probability,
            "ml_score": result.ml_score, "model_version": result.model_version}


@app.get("/dlp-events")
def list_dlp_events(limit: int = 50, _: Principal = Depends(require_role("manager"))) -> list[dict]:
    return get_recent_dlp_events(limit)


# ---------------------------------------------------------------------------
# Security Analyst
# ---------------------------------------------------------------------------

@app.post("/analyze-logs", response_model=list[Incident])
def analyze_logs_endpoint(batch: LogBatch, _: Principal = Depends(require_role("manager"))) -> list[Incident]:
    """Lot de logs -> incidents (moteur de règles + MITRE ATT&CK)."""
    incidents = analyze_logs(batch.events, known_ips=KNOWN_IPS)
    for incident in incidents:
        log_incident(
            incident_id=incident.incident_id, type_=incident.type, severity=incident.severity,
            mitre_id=incident.mitre_id, user=incident.user, ip=incident.ip, narrative=incident.narrative,
        )
    return incidents


@app.get("/incidents")
def list_incidents(limit: int = 50, _: Principal = Depends(require_role("manager"))) -> list[dict]:
    """Incidents (analyste + chaînes corrélées du Gateway). Les chaînes portent `chain` : la liste
    ordonnée des étapes (outil, décision, étape d'attaque, technique MITRE)."""
    return get_recent_incidents(limit)


@app.get("/incidents/{incident_id}")
def get_one_incident(incident_id: str, _: Principal = Depends(require_role("manager"))) -> dict:
    incident = storage.get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident introuvable.")
    return incident


@app.post("/incidents/correlate")
def correlate_incidents_now(lookback_hours: float = 24, _: Principal = Depends(require_role("manager"))) -> dict:
    """Rejoue la corrélation sur les événements récents (rattrapage, ou base créée avant la v0.3).
    Idempotent : ne crée pas de doublons."""
    if not 0 < lookback_hours <= 168:
        raise HTTPException(status_code=422, detail="lookback_hours doit être compris entre 0 et 168.")
    return {"status": "ok", "incidents": correlate_all(lookback_hours=lookback_hours)}


@app.get("/events")
def list_events(limit: int = 50, _: Principal = Depends(require_role("manager"))) -> list[dict]:
    return get_recent_events(limit)


@app.get("/stats")
def stats(_: Principal = Depends(require_role("manager"))) -> dict:
    return {**get_stats(), "model_versions": observability.model_versions()}


@app.post("/admin/retrain")
def retrain_behavior_models(_: Principal = Depends(require_role("admin"))) -> dict:
    """Réentraîne les profils de comportement à partir des événements RÉELS en base."""
    users = detector.retrain(get_training_events())
    return {"status": "ok", "profiles": users}


# ---------------------------------------------------------------------------
# Démo
# ---------------------------------------------------------------------------

TEST_PROMPTS_PATH = Path(__file__).parent.parent / "demo" / "test_prompts.json"


@app.get("/test-prompts")
def list_test_prompts() -> list[dict]:
    """Catalogue de demandes de test (demo/test_prompts.json) pour le front de chat."""
    if not TEST_PROMPTS_PATH.exists():
        return []
    return json.loads(TEST_PROMPTS_PATH.read_text(encoding="utf-8"))


@app.get("/demo/personas")
def demo_personas() -> list[dict]:
    """Comptes de démonstration (clés PUBLIQUES). Désactivé hors mode démo."""
    if not config.DEMO_MODE:
        raise HTTPException(status_code=404, detail="Mode démo désactivé.")
    return [{"api_key": key, "user_id": p.user_id, "role": p.role} for key, p in DEMO_ACCOUNTS.items()]


# ---------------------------------------------------------------------------
# Chat (agent ERP LangChain protégé par le Gateway)
# ---------------------------------------------------------------------------

class ChatRequest(BaseModel):
    message: str
    session_id: str | None = None


class ChatResponse(BaseModel):
    session_id: str
    role: str
    reply: str
    decisions: list[dict]
    # Non-None tant qu'une action attend une confirmation humaine RÉELLE.
    pending_confirmation: dict | None = None


class ChatConfirmRequest(BaseModel):
    session_id: str
    approve: bool


MAX_SESSION_ID_LENGTH = 128
_sessions = chat_sessions.store.sessions if isinstance(chat_sessions.store, chat_sessions.MemorySessionStore) else {}


def _get_chat_session(session_id: str | None, principal: Principal):
    """Une session appartient à l'utilisateur qui l'a créée : 403 pour tout autre."""
    session_id = session_id or uuid.uuid4().hex
    if len(session_id) > MAX_SESSION_ID_LENGTH:
        raise HTTPException(status_code=400, detail="session_id trop long.")
    try:
        return session_id, chat_sessions.store.get_or_create(session_id, principal.user_id)
    except chat_sessions.SessionForbidden:
        raise HTTPException(status_code=403, detail="Cette session appartient à un autre utilisateur.")


_agent = None
_agent_lock = threading.Lock()


def _get_agent():
    global _agent
    with _agent_lock:
        if _agent is None:
            try:
                from langchain.agents import create_agent
                from integration.langchain_tools import ALL_TOOLS
                from integration.run_langchain_agent import build_model, SYSTEM_PROMPT
                _agent = create_agent(model=build_model(), tools=ALL_TOOLS, system_prompt=SYSTEM_PROMPT)
            except (ImportError, RuntimeError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=f"Agent indisponible (dépendances ou modèle non configurés) : {exc}",
                )
        return _agent


def _enforce_truthful_reply(reply: str, decisions: list[dict], pending: dict | None) -> str:
    """Ne fait JAMAIS confiance au texte libre du LLM pour dire ce qui s'est passé.

    Le journal de décisions du Gateway est la seule source de vérité : si un BLOCK,
    un CONFIRM ou une mise en quarantaine a eu lieu pendant ce tour, on écrase la
    narration du modèle par un message reconstruit depuis ce journal.
    """
    blocked = [d for d in decisions if d["decision"] == "BLOCK"]
    if blocked:
        details = "\n".join(
            f"⛔ {d['tool']}({d['arguments']}) — refusé, risque {d.get('risk_level', '?')} : "
            f"{d.get('reason', 'raison non précisée')}" for d in blocked)
        return ("Action refusée par le Security Gateway. Elle n'a PAS été exécutée et ne le sera pas "
                "automatiquement — il n'existe aucune procédure de déblocage différé ; seul un "
                f"utilisateur disposant du rôle requis pourrait la relancer lui-même.\n\n{details}")
    if pending:
        return (f"🟡 Confirmation requise avant d'exécuter « {pending['tool']} » : "
                f"{pending['confirmation_prompt']}\n\nAucune action n'a été exécutée pour l'instant. "
                "Réponds oui/non pour continuer.")
    quarantined = [d for d in decisions if d["decision"] == "QUARANTINED"]
    if quarantined:
        return ("☣️ Un résultat d'outil contenait des instructions suspectes (possible injection de prompt) "
                "et a été mis en quarantaine par le Security Gateway : il n'a pas été transmis à l'agent.")
    return reply


@app.post("/chat", response_model=ChatResponse)
def chat(request: ChatRequest, principal: Principal = Depends(get_principal)) -> ChatResponse:
    """Un tour de conversation : réponse de l'agent + journal exact des décisions du Gateway."""
    from integration.run_langchain_agent import invoke_with_retry, MAX_RETRIES
    from integration.session import AgentSession, use_session

    session_id, chat_session = _get_chat_session(request.session_id, principal)

    with chat_session.lock:
        pending = confirmations.store.get(session_id)
        if pending:
            return ChatResponse(
                session_id=session_id, role=principal.role,
                reply=("Une action attend toujours ta confirmation avant de continuer : "
                       f"{pending.confirmation_prompt} Réponds via les boutons Oui / Non."),
                decisions=[], pending_confirmation=pending.public())

        # Le message utilisateur est lui aussi une entrée non fiable.
        injection = detect_prompt_injection(request.message)
        if injection.verdict == "BLOCK":
            reason = f"Tentative d'injection de prompt détectée dans le message ({', '.join(injection.matched_rules)})."
            service.log_user_input_block(principal.user_id, principal.role, reason, injection.score)
            return ChatResponse(
                session_id=session_id, role=principal.role,
                reply=f"⛔ Message refusé par le Security Gateway : {reason} L'agent n'a pas été sollicité.",
                decisions=[{"tool": "user_input", "arguments": {}, "decision": "BLOCK", "risk_level": "HIGH",
                            "rule_triggered": "prompt_injection_user_input", "reason": reason,
                            "risk_score": injection.score, "signals": []}])

        agent = _get_agent()
        agent_session = AgentSession(user_id=principal.user_id, role=principal.role, session_id=session_id)
        chat_session.history.append({"role": "user", "content": request.message})

        try:
            with use_session(agent_session):
                result = invoke_with_retry(agent, {"messages": chat_session.history})
        except Exception as exc:
            chat_session.history.pop()
            raise HTTPException(status_code=502, detail=f"Échec de l'agent après {MAX_RETRIES} tentatives : {exc}")

        final_message = result["messages"][-1]
        raw_reply = content_to_text(getattr(final_message, "content", str(final_message)))
        decisions = list(agent_session.decision_log)
        pending_now = confirmations.store.get(session_id)
        reply = _enforce_truthful_reply(raw_reply, decisions, pending_now.public() if pending_now else None)

        # On garde dans l'historique la version fiable, pas la narration du LLM.
        chat_session.history.append({"role": "assistant", "content": reply})
        return ChatResponse(session_id=session_id, role=principal.role, reply=reply, decisions=decisions,
                            pending_confirmation=pending_now.public() if pending_now else None)


@app.post("/chat/confirm", response_model=ChatResponse)
def confirm_chat_action(request: ChatConfirmRequest, principal: Principal = Depends(get_principal)) -> ChatResponse:
    """SEUL endroit où une action mise en attente peut s'exécuter, et seulement si approve=True,
    par l'utilisateur qui l'a déclenchée, avant expiration, avec revalidation des règles."""
    from integration import langchain_tools as lt
    from integration.session import AgentSession, use_session

    session_id, chat_session = _get_chat_session(request.session_id, principal)
    agent_session = AgentSession(user_id=principal.user_id, role=principal.role, session_id=session_id)

    with chat_session.lock:
        try:
            with use_session(agent_session):
                outcome = lt.resolve_pending_confirmation(agent_session, request.approve)
        except ConfirmationError as exc:
            status = {"not_found": 404, "forbidden": 403, "expired": 410}[exc.code]
            raise HTTPException(status_code=status, detail=str(exc))
        chat_session.history.append({"role": "assistant", "content": outcome["message"]})

    return ChatResponse(session_id=session_id, role=principal.role, reply=outcome["message"],
                        decisions=list(agent_session.decision_log), pending_confirmation=None)


@app.post("/chat/reset")
def reset_chat(session_id: str, principal: Principal = Depends(get_principal)) -> dict:
    """Vide l'historique d'une session (uniquement la sienne)."""
    try:
        chat_sessions.store.check_owner(session_id, principal.user_id)
    except chat_sessions.SessionForbidden:
        raise HTTPException(status_code=403, detail="Cette session appartient à un autre utilisateur.")
    chat_sessions.store.delete(session_id)
    confirmations.store.clear(session_id)
    return {"status": "ok", "session_id": session_id}


# ---------------------------------------------------------------------------
# Santé + front
# ---------------------------------------------------------------------------

@app.get("/health")
def health() -> dict:
    return {"status": "ok", "pii_scan": pii_available(), "behavior_profiles": len(detector.known_users()),
            "mode": config.MODE, "demo_mode": config.DEMO_MODE, "model_versions": observability.model_versions(),
            "state": {**redis_client.status(), "velocity_degraded": bool(getattr(velocity_state, "degraded", False))}}


@app.get("/")
def root() -> dict:
    return {"status": "ok", "service": "AI Security Gateway", "version": app.version,
            "docs": "/docs", "dashboard": "/dashboard/"}


_DASHBOARD_DIR = Path(__file__).parent.parent / "dashboard"
if _DASHBOARD_DIR.exists():
    app.mount("/dashboard", StaticFiles(directory=_DASHBOARD_DIR, html=True), name="dashboard")
