"""
Sessions de chat (historique de conversation + propriétaire), en mémoire ou dans Redis.

Contrat commun : `store.get_or_create(session_id, owner)` -> session ; `session.owner` ; `session.history`
(liste de {"role", "content"}) ; `with session.lock:` autour de TOUT tour de conversation ; `store.delete(id)`.

  * Mémoire  : dict + threading.Lock par session (défaut).
  * Redis    : un JSON par session (`gw:chat:<id>`, TTL glissant), création atomique (SET NX), et un VERROU
               DISTRIBUÉ par session (`gw:chatlock:<id>`, SET NX PX + jeton). À l'entrée du verrou on RECHARGE
               l'historique, à la sortie on le SAUVEGARDE : deux instances ne s'écrasent donc pas.

Le verrou est volontairement sans Lua : acquisition = SET NX PX, libération = WATCH/MULTI (ne supprime que si
le jeton est le nôtre). Si le verrou expire pendant un tour très long (> GATEWAY_CHAT_LOCK_HOLD), un autre
tour peut démarrer : risque connu, borné par la durée de détention.
"""

import json
import threading
import time
import uuid

import config
from firewall import redis_client


class SessionForbidden(Exception):
    """La session appartient à un autre utilisateur."""


class SessionBusy(Exception):
    """Le verrou de la session n'a pas pu être obtenu à temps (un autre tour est en cours)."""


# --------------------------------------------------------------------------- mémoire

class MemorySession:
    def __init__(self, owner: str):
        self.owner = owner
        self.history: list[dict] = []
        self.lock = threading.Lock()


class MemorySessionStore:
    def __init__(self) -> None:
        self.sessions: dict[str, MemorySession] = {}
        self._lock = threading.Lock()

    def get_or_create(self, session_id: str, owner: str) -> MemorySession:
        with self._lock:
            session = self.sessions.get(session_id)
            if session is None:
                session = self.sessions[session_id] = MemorySession(owner)
            elif session.owner != owner:
                raise SessionForbidden
        return session

    def check_owner(self, session_id: str, owner: str) -> None:
        with self._lock:
            session = self.sessions.get(session_id)
            if session is not None and session.owner != owner:
                raise SessionForbidden

    def delete(self, session_id: str) -> None:
        with self._lock:
            self.sessions.pop(session_id, None)

    def clear(self) -> None:
        with self._lock:
            self.sessions.clear()


# --------------------------------------------------------------------------- Redis

class _RedisSessionLock:
    """Context manager : verrou distribué + rechargement à l'entrée + sauvegarde à la sortie."""

    def __init__(self, session: "RedisSession") -> None:
        self.session = session
        self.token: str | None = None

    def __enter__(self):
        r, key = self.session.r, redis_client.key("chatlock", self.session.session_id)
        token = uuid.uuid4().hex
        deadline = time.monotonic() + config.CHAT_LOCK_WAIT_SECONDS
        while not r.set(key, token, nx=True, px=config.CHAT_LOCK_HOLD_SECONDS * 1000):
            if time.monotonic() >= deadline:
                raise SessionBusy("Un autre tour de cette conversation est en cours.")
            time.sleep(0.05)
        self.token = token
        try:
            self.session.reload()
        except Exception:
            self._release()
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            self.session.save()
        finally:
            self._release()
        return False

    def _release(self) -> None:
        r, key = self.session.r, redis_client.key("chatlock", self.session.session_id)
        with r.pipeline() as pipe:
            try:
                pipe.watch(key)
                if pipe.get(key) == self.token:
                    pipe.multi()
                    pipe.delete(key)
                    pipe.execute()
            except Exception:
                pass    # verrou déjà expiré ou modifié : rien à libérer


class RedisSession:
    def __init__(self, client, session_id: str, owner: str, history: list[dict] | None = None) -> None:
        self.r, self.session_id, self.owner = client, session_id, owner
        self.history: list[dict] = history or []
        self.lock = _RedisSessionLock(self)

    def _key(self) -> str:
        return redis_client.key("chat", self.session_id)

    def reload(self) -> None:
        raw = self.r.get(self._key())
        self.history = json.loads(raw)["history"] if raw else []

    def save(self) -> None:
        history = self.history[-config.CHAT_MAX_HISTORY_MESSAGES:]
        self.r.set(self._key(), json.dumps({"owner": self.owner, "history": history}, ensure_ascii=False),
                   ex=config.CHAT_SESSION_TTL_SECONDS)


class RedisSessionStore:
    def __init__(self, client=None) -> None:
        self._client = client

    @property
    def r(self):
        if self._client is None:
            self._client = redis_client.get_client()
        return self._client

    def _key(self, session_id: str) -> str:
        return redis_client.key("chat", session_id)

    def get_or_create(self, session_id: str, owner: str) -> RedisSession:
        key = self._key(session_id)
        for _ in range(3):   # la clé peut expirer entre SET NX et GET
            created = self.r.set(key, json.dumps({"owner": owner, "history": []}),
                                 nx=True, ex=config.CHAT_SESSION_TTL_SECONDS)
            if created:
                return RedisSession(self.r, session_id, owner)
            raw = self.r.get(key)
            if raw is None:
                continue
            data = json.loads(raw)
            if data["owner"] != owner:
                raise SessionForbidden
            return RedisSession(self.r, session_id, owner, data["history"])
        raise SessionBusy("Session indisponible, réessaie.")

    def check_owner(self, session_id: str, owner: str) -> None:
        raw = self.r.get(self._key(session_id))
        if raw is not None and json.loads(raw)["owner"] != owner:
            raise SessionForbidden

    def delete(self, session_id: str) -> None:
        self.r.delete(self._key(session_id), redis_client.key("chatlock", session_id))

    def clear(self) -> None:
        redis_client.scan_delete(self.r, redis_client.key("chat", "*"))
        redis_client.scan_delete(self.r, redis_client.key("chatlock", "*"))


def build_store():
    return RedisSessionStore() if config.REDIS_URL else MemorySessionStore()


store = build_store()
