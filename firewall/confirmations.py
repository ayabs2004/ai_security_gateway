"""
Confirmations humaines en attente (CONFIRM -> pause -> approbation -> exécution).

Propriétés de sécurité (chacune est couverte par un test) :
  * LIÉE À L'UTILISATEUR : seul l'utilisateur qui a déclenché l'action peut
    l'approuver (avant : n'importe qui connaissant le session_id).
  * EXPIRE : une confirmation oubliée ne reste pas valable indéfiniment.
  * USAGE UNIQUE : une approbation ne peut pas être rejouée.
  * REVALIDÉE : à l'approbation, l'appelant repasse les règles statiques
    (rôle, destination) — voir firewall.service.revalidate().

Deux backends, MÊMES garanties (tests/test_state_backends.py les vérifie sur les deux) :
  * ConfirmationStore      : mémoire du processus (défaut).
  * RedisConfirmationStore : GATEWAY_REDIS_URL défini. Une confirmation créée par une instance peut être
                             approuvée sur une autre. L'usage unique repose sur GETDEL (atomique) : deux
                             approbations simultanées, une seule gagne. ÉCHEC FERMÉ : si Redis est injoignable,
                             create/resolve lèvent une exception et RIEN n'est exécuté ; aucun repli en mémoire
                             (il casserait l'usage unique entre instances).
"""

import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field

import config
from config import CONFIRMATION_TTL_SECONDS


@dataclass
class PendingConfirmation:
    token: str
    user_id: str
    user_role: str
    session_id: str
    tool: str
    arguments: dict
    destination: str | None
    confirmation_prompt: str
    risk_level: str
    risk_score: int
    rule_triggered: str | None
    reason: str
    created_at: float = field(default_factory=time.time)

    def public(self) -> dict:
        return {
            "token": self.token, "tool": self.tool, "arguments": self.arguments,
            "confirmation_prompt": self.confirmation_prompt, "risk_level": self.risk_level,
            "risk_score": self.risk_score, "rule_triggered": self.rule_triggered,
            "reason": self.reason, "expires_in": max(0, int(CONFIRMATION_TTL_SECONDS - (time.time() - self.created_at))),
        }


class ConfirmationError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code  # not_found | forbidden | expired
        super().__init__(message)


class ConfirmationStore:
    def __init__(self, ttl: int | None = None):
        self._lock = threading.Lock()
        self._items: dict[str, PendingConfirmation] = {}   # session_id -> pending
        self._ttl = ttl

    @property
    def ttl(self) -> int:
        return self._ttl if self._ttl is not None else CONFIRMATION_TTL_SECONDS

    def create(self, **kwargs) -> PendingConfirmation:
        pending = PendingConfirmation(token=uuid.uuid4().hex, **kwargs)
        with self._lock:
            self._items[pending.session_id] = pending  # une seule en attente par session
        return pending

    def get(self, session_id: str) -> PendingConfirmation | None:
        with self._lock:
            pending = self._items.get(session_id)
            if pending and time.time() - pending.created_at > self.ttl:
                del self._items[session_id]
                return None
            return pending

    def resolve(self, session_id: str, user_id: str) -> PendingConfirmation:
        """Retire et renvoie la confirmation si elle appartient à `user_id` et n'a pas expiré."""
        with self._lock:
            pending = self._items.get(session_id)
            if pending is None:
                raise ConfirmationError("not_found", "Aucune action en attente pour cette session.")
            if pending.user_id != user_id:
                raise ConfirmationError("forbidden", "Cette confirmation appartient à un autre utilisateur.")
            del self._items[session_id]   # usage unique, même si expirée
            if time.time() - pending.created_at > self.ttl:
                raise ConfirmationError("expired", "La confirmation a expiré ; relance l'action.")
            return pending

    def clear(self, session_id: str | None = None) -> None:
        with self._lock:
            if session_id is None:
                self._items.clear()
            else:
                self._items.pop(session_id, None)


class RedisConfirmationStore:
    # La clé Redis vit plus longtemps que le TTL métier : une confirmation expirée doit rester lisible
    # pour répondre « expirée » (410) plutôt que « introuvable » (404), comme en mémoire.
    GRACE_SECONDS = 300

    def __init__(self, client=None, ttl: int | None = None):
        self._client = client
        self._ttl = ttl

    @property
    def r(self):
        if self._client is None:
            from firewall.redis_client import get_client
            self._client = get_client()
        return self._client

    @property
    def ttl(self) -> int:
        return self._ttl if self._ttl is not None else CONFIRMATION_TTL_SECONDS

    @staticmethod
    def _key(session_id: str) -> str:
        from firewall.redis_client import key
        return key("confirm", session_id)

    @staticmethod
    def _load(raw: str | None) -> PendingConfirmation | None:
        return PendingConfirmation(**json.loads(raw)) if raw else None

    def create(self, **kwargs) -> PendingConfirmation:
        pending = PendingConfirmation(token=uuid.uuid4().hex, **kwargs)
        self.r.set(self._key(pending.session_id), json.dumps(asdict(pending), default=str),
                   ex=self.ttl + self.GRACE_SECONDS)     # une seule en attente par session (écrase)
        return pending

    def get(self, session_id: str) -> PendingConfirmation | None:
        pending = self._load(self.r.get(self._key(session_id)))
        if pending and time.time() - pending.created_at > self.ttl:
            self.r.delete(self._key(session_id))
            return None
        return pending

    def resolve(self, session_id: str, user_id: str) -> PendingConfirmation:
        key = self._key(session_id)
        pending = self._load(self.r.get(key))
        if pending is None:
            raise ConfirmationError("not_found", "Aucune action en attente pour cette session.")
        if pending.user_id != user_id:     # l'intrus ne consomme PAS la confirmation
            raise ConfirmationError("forbidden", "Cette confirmation appartient à un autre utilisateur.")
        if self.r.getdel(key) is None:     # usage unique : un autre appel vient de la consommer
            raise ConfirmationError("not_found", "Aucune action en attente pour cette session.")
        if time.time() - pending.created_at > self.ttl:
            raise ConfirmationError("expired", "La confirmation a expiré ; relance l'action.")
        return pending

    def clear(self, session_id: str | None = None) -> None:
        if session_id is None:
            from firewall.redis_client import scan_delete
            scan_delete(self.r, self._key("*"))
        else:
            self.r.delete(self._key(session_id))


def build_store():
    return RedisConfirmationStore() if config.REDIS_URL else ConfirmationStore()


store = build_store()
