"""
Client Redis partagé (créé à la demande) + santé.

Le backend Redis est OPTIONNEL : sans GATEWAY_REDIS_URL, rien n'est importé ni connecté et le Gateway
fonctionne exactement comme avant (état en mémoire).
"""

import logging

import config

logger = logging.getLogger("gateway.redis")

_client = None


def enabled() -> bool:
    return bool(config.REDIS_URL) or _client is not None


def get_client():
    global _client
    if _client is None:
        if not config.REDIS_URL:
            raise RuntimeError("GATEWAY_REDIS_URL n'est pas défini")
        import redis   # import tardif : dépendance optionnelle
        _client = redis.Redis.from_url(
            config.REDIS_URL, decode_responses=True,
            socket_timeout=config.REDIS_TIMEOUT_SECONDS,
            socket_connect_timeout=config.REDIS_TIMEOUT_SECONDS,
            health_check_interval=30,
        )
    return _client


def set_client(client) -> None:
    """Injection (tests : fakeredis)."""
    global _client
    _client = client


def key(*parts: str) -> str:
    return ":".join([config.REDIS_PREFIX, *parts])


def ping() -> bool:
    try:
        return bool(get_client().ping())
    except Exception:
        return False


def status() -> dict:
    """Pour /health : jamais d'exception."""
    if not enabled():
        return {"backend": "memory", "redis": None}
    return {"backend": "redis", "redis": "ok" if ping() else "down"}


def scan_delete(client, pattern: str) -> int:
    """Supprime toutes les clés d'un motif (tests / démo). Jamais appelé dans le chemin de décision."""
    n = 0
    for k in client.scan_iter(match=pattern, count=500):
        n += client.delete(k)
    return n
