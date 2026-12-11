"""
Observabilité transverse : identifiant de trace et VERSIONS des modèles/règles qui ont produit une décision.

  * trace_id   : identifiant de la requête HTTP (header X-Request-ID, accepté du client s'il est sain, sinon
                 généré). Toutes les décisions prises pendant cette requête le partagent (un tour de chat peut
                 appeler plusieurs outils). `request_id` reste l'identifiant UNIQUE d'une décision.
  * model_versions : {gateway, injection_rules, injection_ml, anomaly, risk_engine, policies}. Chaque version
                 change dès que ce qu'elle décrit change (hash du contenu), donc « quel modèle a bloqué ça
                 mardi dernier ? » a une réponse, y compris après un réentraînement.
"""

import hashlib
import json
import re
import uuid
from contextvars import ContextVar

GATEWAY_VERSION = "0.5.0"

_trace_id: ContextVar[str | None] = ContextVar("gateway_trace_id", default=None)
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def accept_or_new(incoming: str | None) -> str:
    """Reprend l'identifiant du client seulement s'il est inoffensif (pas d'injection de logs)."""
    return incoming if incoming and _SAFE_ID.match(incoming) else new_id()


def set_trace_id(value: str | None):
    return _trace_id.set(value)


def reset_trace_id(token) -> None:
    _trace_id.reset(token)


def current_trace_id() -> str | None:
    return _trace_id.get()


_static: dict[str, str] | None = None


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:8]


def _static_versions() -> dict[str, str]:
    """Versions qui ne changent qu'avec le code/les fichiers : calculées une fois."""
    global _static
    if _static is None:
        from firewall import risk_engine as re_
        from firewall.policies import POLICIES, ROLE_HIERARCHY
        from security.prompt_injection import RULES_VERSION
        _static = {
            "gateway": GATEWAY_VERSION,
            "injection_rules": RULES_VERSION,
            "risk_engine": "risk-" + _hash([re_.WEIGHTS, re_.SENSITIVITY_POINTS, re_.ANOMALY_MIN_SCORE,
                                            re_.ANOMALY_POINTS_MAX, re_.MONITOR_THRESHOLD,
                                            re_.CONFIRM_THRESHOLD, re_.BLOCK_THRESHOLD]),
            "policies": "policies-" + _hash([POLICIES, ROLE_HIERARCHY]),
        }
    return _static


def model_versions() -> dict[str, str]:
    from firewall.anomaly import detector
    from security import injection_classifier
    return {**_static_versions(), "injection_ml": injection_classifier.model_version(), "anomaly": detector.version}
