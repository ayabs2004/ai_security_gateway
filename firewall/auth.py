"""
Authentification par clé API. Le RÔLE vient d'ici, jamais de la requête.

Correction de sécurité : avant, `/chat` acceptait `role` dans le corps JSON et
`/check` acceptait `user_role` — n'importe quel client pouvait se déclarer admin.

Configuration (GATEWAY_MODE, voir config.py) :
  * production : GATEWAY_API_KEYS='{"<clé>": {"user_id": "alice", "role": "manager"}}' OBLIGATOIRE (sinon démarrage refusé).
  * demo       : comptes de démonstration ci-dessous (clés PUBLIQUES, à ne jamais utiliser hors démo).

L'authentification par clé API est VOLONTAIREMENT simplifiée (prototype) : pas de rotation, d'expiration ni de SSO.
L'objectif est de montrer la chaîne  clé API → Principal → rôle → RBAC.

Les clés ne sont comparées que par leur empreinte SHA-256, avec comparaison à
temps constant.
"""

import hashlib
import hmac
import logging
from dataclasses import dataclass

from fastapi import Header, HTTPException

import config
from firewall.policies import ROLE_HIERARCHY

logger = logging.getLogger("gateway.auth")


@dataclass(frozen=True)
class Principal:
    user_id: str
    role: str

    @property
    def level(self) -> int:
        return ROLE_HIERARCHY.get(self.role, 0)


DEMO_ACCOUNTS: dict[str, Principal] = {
    "demo-guest-00": Principal("guest_00", "guest"),
    "demo-employee-17": Principal("employee_17", "employee"),
    "demo-employee-08": Principal("employee_08", "employee"),
    "demo-salesrep-42": Principal("employee_42", "sales_rep"),
    "demo-manager-05": Principal("manager_05", "manager"),
    "demo-admin-01": Principal("admin_01", "admin"),
}


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _load_registry() -> dict[str, Principal]:
    """Clés réelles configurées -> elles REMPLACENT les comptes de démo (jamais les deux, même en mode demo).
    Sans clés : mode demo = comptes de démonstration ; mode production = démarrage refusé."""
    from_env = config.api_keys_from_env()
    registry: dict[str, Principal] = {}
    if from_env is not None:
        for key, info in from_env.items():
            if info["role"] not in ROLE_HIERARCHY:
                raise ValueError(f"Rôle inconnu dans GATEWAY_API_KEYS : {info['role']}")
            if not config.DEMO_MODE and len(key) < config.MIN_PRODUCTION_KEY_LENGTH:
                raise ValueError(f"Clé API trop courte en mode production (minimum {config.MIN_PRODUCTION_KEY_LENGTH} caractères).")
            registry[_digest(key)] = Principal(info["user_id"], info["role"])
    if not registry and config.DEMO_MODE:
        logger.warning("MODE DEMO : comptes DE DÉMONSTRATION actifs (clés publiques). Ne jamais utiliser hors démo.")
        registry.update({_digest(k): p for k, p in DEMO_ACCOUNTS.items()})
    elif not registry:
        raise RuntimeError("GATEWAY_MODE=production exige GATEWAY_API_KEYS (aucune clé configurée) : démarrage refusé.")
    return registry


_registry: dict[str, Principal] | None = None


def reload_registry() -> None:
    global _registry
    _registry = _load_registry()


def authenticate(api_key: str | None) -> Principal | None:
    global _registry
    if not api_key:
        return None
    if _registry is None:
        _registry = _load_registry()
    candidate = _digest(api_key)
    found = None
    for stored, principal in _registry.items():
        if hmac.compare_digest(stored, candidate):
            found = principal
    return found


def get_principal(x_api_key: str | None = Header(default=None)) -> Principal:
    """Dépendance FastAPI : 401 si la clé est absente ou inconnue."""
    principal = authenticate(x_api_key)
    if principal is None:
        raise HTTPException(status_code=401, detail="Clé API absente ou invalide (en-tête X-API-Key).")
    return principal


def require_role(minimum: str):
    """Fabrique une dépendance FastAPI exigeant un rôle minimum."""
    needed = ROLE_HIERARCHY[minimum]

    def dependency(x_api_key: str | None = Header(default=None)) -> Principal:
        principal = get_principal(x_api_key)
        if principal.level < needed:
            raise HTTPException(status_code=403, detail=f"Rôle '{minimum}' minimum requis.")
        return principal

    return dependency
