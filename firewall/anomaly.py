"""
Détection d'anomalies comportementales, un modèle PAR utilisateur.

Deux modèles interchangeables (GATEWAY_ANOMALY_MODEL=profile | isolation_forest) :

  * ProfileModel (défaut) : profil probabiliste. On estime, à partir de
    l'historique de l'utilisateur, la probabilité de l'outil, de l'heure
    (lissée ±1 h, lissage de Laplace) et du type de destination. Le score est la
    log-vraisemblance négative (naive Bayes), converti en 0..1 par rapport à la
    distribution observée sur SES propres événements normaux.

  * IsolationForestModel (baseline) : la version d'origine du projet, adaptée aux
    mêmes features. Conservée pour comparaison.

POURQUOI LE PROFIL A REMPLACÉ L'ISOLATION FOREST — mesuré, pas supposé
(evaluation/evaluate_anomaly.py, données SIMULÉES, moyenne sur 5 graines) :
un Isolation Forest isole mal un comportement CATÉGORIEL jamais vu (un outil
inconnu, ou un drapeau "externe" constant à l'entraînement) : il n'est pas une
valeur extrême dans l'espace des features. Résultat : AUC ≈ 0,7 contre ≈ 1,0 pour
le profil. L'Isolation Forest reste pertinent pour des features continues
denses (volumes, tailles de réponse), pas pour ce cas.

Autres points :
  * Données RÉELLES : réentraînement depuis les événements loggés en base
    (POST /admin/retrain et au démarrage). L'historique synthétique de
    behavior_history.py ne sert que d'amorçage pour la démo.
  * Anti-empoisonnement : l'entraînement n'utilise que des événements propres
    (db.storage.get_training_events).
  * Cold start : sous MIN_HISTORY_FOR_MODEL événements -> pas de modèle -> None.

Limites assumées : le score est relatif au profil de l'utilisateur (il ne voit pas
un attaquant qui imite parfaitement les habitudes de sa victime) ; l'évaluation
chiffrée porte sur des scénarios simulés, elle valide la méthode, pas la
performance en production.
"""

import hashlib
import json
import math
import os
import threading
from datetime import datetime, timezone

import numpy as np
from sklearn.ensemble import IsolationForest

from config import get_timezone
from firewall.behavior_history import generate_history

MIN_HISTORY_FOR_MODEL = 15
KNOWN_TOOL_SPACE = 8          # nb d'outils possibles pour le lissage de Laplace
THRESHOLD_QUANTILE = 0.99     # ~1 % des événements normaux d'entraînement au-dessus du seuil
SIGMOID_WIDTH = 0.5           # en nats : à seuil+1 nat le score vaut ~0.88


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, x))))


class ProfileModel:
    def __init__(self, events: list[dict], alpha: float = 0.5, smooth: int = 1):
        n = len(events)
        self.n_events = n
        self.alpha = alpha
        self.tool_counts: dict[str, int] = {}
        hour_counts = np.zeros(24)
        self.ext_counts = [0, 0]
        for e in events:
            self.tool_counts[e["tool_name"]] = self.tool_counts.get(e["tool_name"], 0) + 1
            hour_counts[e["hour"]] += 1
            self.ext_counts[int(bool(e.get("external", False)))] += 1
        smoothed = np.array([
            sum(hour_counts[(h + d) % 24] for d in range(-smooth, smooth + 1)) / (2 * smooth + 1)
            for h in range(24)
        ])
        self.p_hour = (smoothed + alpha) / (n + alpha * 24)
        train_nll = np.array([self._nll(e["tool_name"], e["hour"], bool(e.get("external", False))) for e in events])
        self.threshold = float(np.quantile(train_nll, THRESHOLD_QUANTILE))

    def _nll(self, tool: str, hour: int, external: bool) -> float:
        a, n = self.alpha, self.n_events
        p_tool = (self.tool_counts.get(tool, 0) + a) / (n + a * KNOWN_TOOL_SPACE)
        p_ext = (self.ext_counts[int(external)] + a) / (n + 2 * a)
        return -(math.log(p_tool) + math.log(self.p_hour[hour]) + math.log(p_ext))

    def score(self, tool_name: str, hour: int, external: bool = False) -> float:
        nll = self._nll(tool_name, hour, external)
        return round(_sigmoid((nll - self.threshold) / SIGMOID_WIDTH), 3)

    def score_batch(self, events: list[dict]) -> list[float]:
        return [self.score(e["tool_name"], e["hour"], e.get("external", False)) for e in events]

    # Raw score pour l'évaluation (sans normalisation)
    def raw(self, tool_name: str, hour: int, external: bool = False) -> float:
        return self._nll(tool_name, hour, external)


class IsolationForestModel:
    """Baseline : Isolation Forest sur des features de fréquence empirique."""

    def __init__(self, events: list[dict], seed: int = 42):
        self._profile = ProfileModel(events)  # sert uniquement à calculer les features
        self.n_events = len(events)
        X = np.array([self._features(e["tool_name"], e["hour"], bool(e.get("external", False))) for e in events])
        self.model = IsolationForest(n_estimators=200, random_state=seed).fit(X)
        train_raw = -self.model.decision_function(X)
        self.threshold = float(np.quantile(train_raw, THRESHOLD_QUANTILE))
        self.width = max(float(train_raw.std()), 1e-3)

    def _features(self, tool: str, hour: int, external: bool) -> list[float]:
        p = self._profile
        return [p.tool_counts.get(tool, 0) / p.n_events, p.p_hour[hour] * 24, p.ext_counts[int(external)] / p.n_events]

    def raw(self, tool_name: str, hour: int, external: bool = False) -> float:
        return float(-self.model.decision_function(np.array([self._features(tool_name, hour, external)]))[0])

    def score(self, tool_name: str, hour: int, external: bool = False) -> float:
        return round(_sigmoid((self.raw(tool_name, hour, external) - self.threshold) / self.width), 3)

    def score_batch(self, events: list[dict]) -> list[float]:
        """Notation vectorisée (une seule passe du forest) — utile pour l'évaluation."""
        X = np.array([self._features(e["tool_name"], e["hour"], bool(e.get("external", False))) for e in events])
        raw = -self.model.decision_function(X)
        return [round(_sigmoid((r - self.threshold) / self.width), 3) for r in raw]


MODEL_CLASSES = {"profile": ProfileModel, "isolation_forest": IsolationForestModel}


def fit_user_model(events: list[dict], kind: str | None = None):
    """events : [{"tool_name": str, "hour": int, "external": bool}, ...]"""
    if len(events) < MIN_HISTORY_FOR_MODEL:
        return None
    kind = kind or os.environ.get("GATEWAY_ANOMALY_MODEL", "profile")
    return MODEL_CLASSES[kind](events)


def _db_events_to_training(rows: list[dict]) -> dict[str, list[dict]]:
    tz = get_timezone()
    by_user: dict[str, list[dict]] = {}
    for row in rows:
        try:
            ts = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            continue
        by_user.setdefault(row["user_id"], []).append({
            "tool_name": row["tool_name"],
            "hour": ts.astimezone(tz).hour,
            "external": bool(row.get("external_dest")),
        })
    return by_user


class AnomalyDetector:
    def __init__(self, use_bootstrap: bool = True):
        self._lock = threading.Lock()
        self._models: dict[str, object] = {}
        self._trained = False
        self.use_bootstrap = use_bootstrap
        self.version = "untrained"

    def retrain(self, db_rows: list[dict] | None = None) -> dict[str, int]:
        """Réentraîne tous les modèles. Retourne {user_id: nb_événements_utilisés}."""
        by_user: dict[str, list[dict]] = {}
        if self.use_bootstrap:
            for e in generate_history():
                by_user.setdefault(e["user_id"], []).append(
                    {"tool_name": e["tool_name"], "hour": e["hour"], "external": False})
        for user_id, events in _db_events_to_training(db_rows or []).items():
            by_user.setdefault(user_id, []).extend(events)

        models = {}
        for user_id, events in by_user.items():
            m = fit_user_model(events)
            if m is not None:
                models[user_id] = m
        kind = os.environ.get("GATEWAY_ANOMALY_MODEL", "profile")
        digest = hashlib.sha256(json.dumps(sorted((u, m.n_events) for u, m in models.items())).encode()).hexdigest()[:6]
        version = f"anomaly-{kind}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{digest}"
        with self._lock:
            self._models = models
            self._trained = True
            self.version = version
        return {u: m.n_events for u, m in models.items()}

    def _ensure_trained(self) -> None:
        if not self._trained:
            self.retrain()

    def score(self, user_id: str, tool_name: str, hour: int, external: bool = False) -> float | None:
        self._ensure_trained()
        with self._lock:
            model = self._models.get(user_id)
        return None if model is None else model.score(tool_name, hour, external)

    def known_users(self) -> list[str]:
        self._ensure_trained()
        with self._lock:
            return list(self._models.keys())


detector = AnomalyDetector()


def get_anomaly_score(user_id: str, tool_name: str, hour: int, external: bool = False) -> float | None:
    return detector.score(user_id, tool_name, hour, external)


def known_users() -> list[str]:
    return detector.known_users()
