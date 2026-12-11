"""
Signaux comportementaux à court terme :

1. VÉLOCITÉ : trop d'appels en peu de temps pour un même utilisateur.
2. SÉQUENCE : enchaînement d'outils ressemblant à un scénario connu
   (reconnaissance -> extraction), même si chaque étape est autorisée seule.

Corrections par rapport à la première version :
  * L'heure est celle du SERVEUR (paramètre `now` injecté par le moteur), plus
    celle du client : un timestamp falsifié ne peut plus vider la fenêtre.
  * Verrou (threading.Lock) : les endpoints FastAPI synchrones tournent dans un
    pool de threads, les deque partagés ne sont pas thread-safe sans verrou.
  * Une séquence ne se déclenche QUE si l'appel courant la COMPLÈTE, et
    l'historique de l'utilisateur est purgé après un match. Avant, le motif
    "get_customer x3" restait vrai pour tous les appels suivants (alerte collante).
  * Fenêtre temporelle sur les séquences (un get_customer d'hier ne compte pas).

DEUX BACKENDS, même interface (reset / record_call / record_tool) :
  * BehaviorState        : mémoire du processus (défaut). Perdu au redémarrage, non partagé.
  * RedisBehaviorState   : GATEWAY_REDIS_URL défini. Les compteurs sont communs à toutes les instances et
                           survivent au redémarrage. Vélocité = ZSET (fenêtre glissante) ; séquences = LISTE
                           (l'ordre d'insertion compte, or un ZSET trierait les ex æquo par ordre lexical).
                           Chaque mise à jour est un MULTI/EXEC : atomique.
  * ResilientBehaviorState : Redis + repli mémoire. Si Redis tombe, la détection continue PAR INSTANCE
                           (dégradée, journalisée, visible dans /health) plutôt que de s'aveugler ou de bloquer
                           tout le trafic. Ce choix ne s'applique QU'À ces signaux additifs ; les confirmations
                           humaines, elles, échouent fermé (voir confirmations.py).

Limite Redis assumée : entre la lecture d'une séquence et sa purge (DEL après un match), deux instances
traitant le MÊME utilisateur au même instant peuvent toutes deux signaler la séquence (double alerte, jamais
d'alerte manquée). L'horloge est celle du serveur applicatif : un décalage d'horloge entre instances décale
d'autant les fenêtres.
"""

import logging
import threading
import uuid
from collections import defaultdict, deque
from datetime import datetime

import config
from config import (
    VELOCITY_WINDOW_SECONDS, VELOCITY_BURST_THRESHOLD,
    SEQUENCE_WINDOW_SECONDS, SEQUENCE_MEMORY,
)

# Chaque séquence est une sous-suite ORDONNÉE (pas forcément consécutive).
SUSPICIOUS_SEQUENCES = [
    ([ "get_customer", "update_customer", "export_database"],
     "Reconnaissance puis modification puis export : scénario typique de préparation d'exfiltration."),
    (["get_invoice", "get_customer", "export_database"],
     "Consultation large de données suivie d'un export : ressemble à une collecte avant exfiltration."),
    (["get_customer", "get_customer", "get_customer"],
     "Consultation répétée de fiches clients en peu de temps : ressemble à un scan "
     "systématique de la base, souvent une étape de reconnaissance avant exfiltration."),
]


def _is_subsequence_ending_with_last(needle: list[str], haystack: list[str]) -> bool:
    """needle est une sous-suite de haystack ET son dernier élément est le dernier
    appel de haystack (= l'appel courant complète bien la séquence)."""
    if not haystack or haystack[-1] != needle[-1]:
        return False
    it = iter(haystack)
    return all(tool in it for tool in needle)


class BehaviorState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: dict[str, deque] = defaultdict(deque)
        self._tools: dict[str, deque] = defaultdict(lambda: deque(maxlen=SEQUENCE_MEMORY))

    def reset(self) -> None:
        with self._lock:
            self._calls.clear()
            self._tools.clear()

    def record_call(self, user_id: str, now: datetime) -> dict:
        ts = now.timestamp()
        with self._lock:
            history = self._calls[user_id]
            history.append(ts)
            cutoff = ts - VELOCITY_WINDOW_SECONDS
            while history and history[0] < cutoff:
                history.popleft()
            count = len(history)
        return {"is_burst": count >= VELOCITY_BURST_THRESHOLD, "count_in_window": count}

    def record_tool(self, user_id: str, tool_name: str, now: datetime) -> dict:
        ts = now.timestamp()
        with self._lock:
            history = self._tools[user_id]
            history.append((ts, tool_name))
            # on ne garde que les appels récents
            while history and history[0][0] < ts - SEQUENCE_WINDOW_SECONDS:
                history.popleft()
            names = [name for _, name in history]

            result = _match_sequence(names)
            if result["matched"]:
                history.clear()  # purge : pas d'alerte collante
            return result


logger = logging.getLogger("gateway.state")


def _match_sequence(names: list[str]) -> dict:
    for sequence, explanation in SUSPICIOUS_SEQUENCES:
        if _is_subsequence_ending_with_last(sequence, names):
            return {"matched": True, "explanation": explanation, "sequence": sequence}
    return {"matched": False, "explanation": None, "sequence": None}


class RedisBehaviorState:
    """Même contrat que BehaviorState, état dans Redis (partagé entre instances)."""

    def __init__(self, client=None) -> None:
        self._client = client

    @property
    def r(self):
        if self._client is None:
            from firewall.redis_client import get_client
            self._client = get_client()
        return self._client

    @staticmethod
    def _key(kind: str, user_id: str) -> str:
        from firewall.redis_client import key
        return key(kind, user_id)

    def reset(self) -> None:
        """Tests / démo uniquement : efface TOUS les compteurs (toutes instances)."""
        for kind in ("vel", "seq"):
            for k in self.r.scan_iter(match=self._key(kind, "*"), count=500):
                self.r.delete(k)

    def record_call(self, user_id: str, now: datetime) -> dict:
        ts = now.timestamp()
        key = self._key("vel", user_id)
        pipe = self.r.pipeline(transaction=True)
        pipe.zadd(key, {uuid.uuid4().hex: ts})
        pipe.zremrangebyscore(key, "-inf", f"({ts - VELOCITY_WINDOW_SECONDS}")
        pipe.zcard(key)
        pipe.expire(key, VELOCITY_WINDOW_SECONDS * 2)
        count = pipe.execute()[2]
        return {"is_burst": count >= VELOCITY_BURST_THRESHOLD, "count_in_window": count}

    def record_tool(self, user_id: str, tool_name: str, now: datetime) -> dict:
        ts = now.timestamp()
        key = self._key("seq", user_id)
        pipe = self.r.pipeline(transaction=True)
        pipe.rpush(key, f"{ts!r}|{tool_name}")
        pipe.ltrim(key, -SEQUENCE_MEMORY, -1)
        pipe.lrange(key, 0, -1)
        pipe.expire(key, SEQUENCE_WINDOW_SECONDS * 2)
        entries = pipe.execute()[2]

        cutoff = ts - SEQUENCE_WINDOW_SECONDS
        names = []
        for entry in entries:
            entry_ts, _, name = entry.partition("|")
            if float(entry_ts) >= cutoff:      # hors fenêtre = ne compte plus (comme la purge en mémoire)
                names.append(name)
        result = _match_sequence(names)
        if result["matched"]:
            self.r.delete(key)                 # purge : pas d'alerte collante
        return result


class ResilientBehaviorState:
    """Redis d'abord ; si Redis est injoignable, repli sur la mémoire locale (détection dégradée)."""

    def __init__(self, primary, fallback) -> None:
        self.primary, self.fallback = primary, fallback
        self.degraded = False
        self._degraded_lock = threading.Lock()

    def _mark(self, degraded: bool, exc: Exception | None = None) -> None:
        with self._degraded_lock:
            if degraded and not self.degraded:
                logger.error("Redis injoignable : vélocité/séquences en mémoire locale (détection dégradée) : %s", exc)
            elif not degraded and self.degraded:
                logger.warning("Redis rétabli : vélocité/séquences de nouveau partagées.")
            self.degraded = degraded

    def _run(self, name: str, *args):
        try:
            out = getattr(self.primary, name)(*args)
            self._mark(False)
            return out
        except Exception as exc:   # redis.RedisError, timeouts, connexion refusée...
            self._mark(True, exc)
            return getattr(self.fallback, name)(*args)

    def reset(self) -> None:
        self.fallback.reset()
        try:
            self.primary.reset()
        except Exception as exc:
            self._mark(True, exc)

    def record_call(self, user_id: str, now: datetime) -> dict:
        return self._run("record_call", user_id, now)

    def record_tool(self, user_id: str, tool_name: str, now: datetime) -> dict:
        return self._run("record_tool", user_id, tool_name, now)


def build_state():
    """Mémoire par défaut ; Redis (avec repli) si GATEWAY_REDIS_URL est défini."""
    if config.REDIS_URL:
        return ResilientBehaviorState(RedisBehaviorState(), BehaviorState())
    return BehaviorState()


# Instance partagée par le moteur (remplaçable dans les tests).
state = build_state()


def check_velocity(user_id: str, now: datetime) -> dict:
    return state.record_call(user_id, now)


def check_sequence(user_id: str, tool_name: str, now: datetime) -> dict:
    return state.record_tool(user_id, tool_name, now)
