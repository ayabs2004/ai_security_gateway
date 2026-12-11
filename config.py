"""
Configuration centrale du Gateway (variables d'environnement).

Tout ce qui est un réglage de déploiement vit ici, pas éparpillé dans le code.
"""

import json
import os
from datetime import timezone, tzinfo
from zoneinfo import ZoneInfo


def _env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name)
    if not raw:
        return default
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


# Domaines considérés comme internes (comparaison EXACTE du domaine, pas de endswith
# sur la chaîne entière : voir firewall/destinations.py).
INTERNAL_DOMAINS: list[str] = _env_list("GATEWAY_INTERNAL_DOMAINS", ["monentreprise.com"])

# Fuseau utilisé pour juger les "heures habituelles" d'un utilisateur.
def get_timezone() -> tzinfo:
    name = os.environ.get("GATEWAY_TIMEZONE", "UTC")
    try:
        return ZoneInfo(name)
    except Exception:
        return timezone.utc


# Origines autorisées pour CORS (le dashboard est servi par l'API elle-même,
# donc same-origin par défaut ; ceci ne sert que pour un front hébergé ailleurs).
CORS_ORIGINS: list[str] = [
    o.strip() for o in os.environ.get("GATEWAY_CORS_ORIGINS", "").split(",") if o.strip()
]

# Mode démo : expose /demo/personas (clés API de démonstration) pour que le
# front de chat puisse changer de persona. À DÉSACTIVER hors démo.
# Par défaut : actif seulement si aucune clé réelle n'est configurée.
def api_keys_from_env() -> dict | None:
    """GATEWAY_API_KEYS = '{"<clé>": {"user_id": "...", "role": "..."}}'"""
    raw = os.environ.get("GATEWAY_API_KEYS")
    if not raw:
        return None
    return json.loads(raw)


VALID_MODES = ("demo", "production")
MIN_PRODUCTION_KEY_LENGTH = 16


def resolve_mode(env=None) -> str:
    """Mode d'exécution EXPLICITE : GATEWAY_MODE=demo | production.

      demo        -> configuration simplifiée : comptes de démonstration (clés publiques), /demo/personas, heure simulée.
      production  -> configuration STRICTE : GATEWAY_API_KEYS obligatoire (sinon le démarrage échoue), clés d'au moins
                     16 caractères, aucune route ni compte de démonstration.

    Compatibilité : sans GATEWAY_MODE, l'ancien GATEWAY_DEMO_MODE=0/1 est respecté ; sans rien, on reste en « demo »
    tant qu'aucune clé réelle n'est configurée (comportement des versions précédentes).
    """
    env = os.environ if env is None else env
    raw = (env.get("GATEWAY_MODE") or "").strip().lower()
    if raw:
        if raw not in VALID_MODES:
            raise ValueError(f"GATEWAY_MODE invalide : {raw!r} (attendu : {' | '.join(VALID_MODES)})")
        return raw
    legacy = env.get("GATEWAY_DEMO_MODE")
    if legacy is not None:
        return "demo" if legacy == "1" else "production"
    return "demo" if not env.get("GATEWAY_API_KEYS") else "production"


MODE: str = resolve_mode()
DEMO_MODE: bool = MODE == "demo"

# Durée de vie d'une confirmation humaine en attente (secondes).
CONFIRMATION_TTL_SECONDS: int = int(os.environ.get("GATEWAY_CONFIRMATION_TTL", "300"))

# Fenêtres de détection comportementale.
VELOCITY_WINDOW_SECONDS: int = 60
VELOCITY_BURST_THRESHOLD: int = 4
SEQUENCE_WINDOW_SECONDS: int = 300
SEQUENCE_MEMORY: int = 8

# Fichier SQLite (surchargeable pour les tests).
DB_PATH: str | None = os.environ.get("GATEWAY_DB_PATH")

# Corrélation d'incidents (analyst/correlation.py).
# Deux étapes du même utilisateur séparées de plus de cette durée appartiennent à deux incidents distincts.
INCIDENT_CORRELATION: bool = os.environ.get("GATEWAY_INCIDENT_CORRELATION", "1") == "1"
INCIDENT_WINDOW_MINUTES: float = float(os.environ.get("GATEWAY_INCIDENT_WINDOW_MINUTES", "15"))
INCIDENT_LOOKBACK_HOURS: float = float(os.environ.get("GATEWAY_INCIDENT_LOOKBACK_HOURS", "24"))

# --- État partagé (Redis) ------------------------------------------------------------------
# Vide = état EN MÉMOIRE (une seule instance, perdu au redémarrage). Défini = vélocité, séquences,
# confirmations humaines et sessions de chat vivent dans Redis : plusieurs instances, survie au redémarrage.
REDIS_URL: str | None = os.environ.get("GATEWAY_REDIS_URL") or None
REDIS_PREFIX: str = os.environ.get("GATEWAY_REDIS_PREFIX", "gw")
REDIS_TIMEOUT_SECONDS: float = float(os.environ.get("GATEWAY_REDIS_TIMEOUT", "2"))
# Durée de vie (glissante) d'une session de chat dans Redis.
CHAT_SESSION_TTL_SECONDS: int = int(os.environ.get("GATEWAY_CHAT_SESSION_TTL", "86400"))
# Attente max. du verrou d'une session (un tour d'agent peut durer) et durée max. de détention.
CHAT_LOCK_WAIT_SECONDS: float = float(os.environ.get("GATEWAY_CHAT_LOCK_WAIT", "60"))
CHAT_LOCK_HOLD_SECONDS: int = int(os.environ.get("GATEWAY_CHAT_LOCK_HOLD", "300"))
CHAT_MAX_HISTORY_MESSAGES: int = 200
