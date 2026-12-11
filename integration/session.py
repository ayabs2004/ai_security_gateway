"""
Contexte d'une conversation d'agent : QUI parle (identité authentifiée), dans
quelle session, et le journal des décisions du tour en cours.

Remplace les variables globales de la v1 (CURRENT_USER_ROLE, CURRENT_SESSION_ID,
DECISION_LOG) qui étaient partagées par toutes les conversations : deux
sessions simultanées s'écrasaient, et le rôle de l'une s'appliquait à l'autre.

Le contexte est porté par une ContextVar : chaque requête (thread) a le sien, et
LangChain propage le contexte aux exécutions d'outils.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field


@dataclass
class AgentSession:
    user_id: str
    role: str
    session_id: str
    agent_id: str = "erp_demo_agent"
    decision_log: list[dict] = field(default_factory=list)

    def reset_log(self) -> None:
        self.decision_log.clear()


_current: ContextVar[AgentSession | None] = ContextVar("agent_session", default=None)


def get_session() -> AgentSession:
    session = _current.get()
    if session is None:
        raise RuntimeError("Aucune AgentSession active : entoure l'appel de `with use_session(...)`.")
    return session


@contextmanager
def use_session(session: AgentSession):
    token = _current.set(session)
    try:
        yield session
    finally:
        _current.reset(token)
