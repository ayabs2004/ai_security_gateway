"""
Risk Engine : combine des SIGNAUX indépendants en un score de risque 0-100.

Avant, evaluate() était une cascade de `return` : le premier signal déclenché
gagnait et masquait tous les autres (une séquence suspecte ET un envoi externe ET
une anomalie donnaient la même réponse qu'un seul de ces signaux). Ici, chaque
signal apporte des points, le score cumulé décide, et la réponse liste TOUTES
les raisons.

Deux mécanismes complémentaires :
  * Signaux "durs" (hard_block) : règle non négociable, quel que soit le score
    (rôle insuffisant, export externe interdit, secret détecté...). Le score
    monte alors à 100.
  * Planchers (floor) : la policy peut exiger au moins CONFIRM (action
    destructive, confirmation obligatoire) même si le score est bas.

LES POIDS CI-DESSOUS SONT DES POINTS DE DÉPART CALIBRÉS SUR LES SCÉNARIOS DE
demo/attacks/ ET tests/test_scenarios.py, PAS DES VÉRITÉS UNIVERSELLES. En
production il faudrait les recalibrer sur du trafic réel (compromis faux
positifs / faux négatifs propre à chaque organisation).
"""

from dataclasses import dataclass

from firewall.models import Decision, RiskLevel

# Points apportés par la sensibilité intrinsèque de l'outil.
SENSITIVITY_POINTS = {"LOW": 5, "MEDIUM": 20, "HIGH": 35, "CRITICAL": 50}

WEIGHTS = {
    "external_destination": 35,   # envoi vers un destinataire hors domaine interne
    "pii_in_content_external": 25,
    "pii_in_content_internal": 10,
    "prompt_injection_suspicious": 30,
    "velocity_burst": 55,
    "suspicious_sequence": 55,
    "cold_start": 5,              # utilisateur sans profil comportemental
}
# CALIBRAGE de ANOMALY_POINTS_MAX : à 70, la première utilisation LÉGITIME d'un outil sensible
# (ex. un admin qui lance delete_user pour la première fois : 70 + 35 = 105) était BLOQUÉE alors
# qu'elle doit passer par un humain. À 40, une anomalie seule ne peut pas bloquer un outil
# HIGH (40 + 35 = 75 -> CONFIRM) ; il faut un second signal indépendant (destination
# externe, vélocité, séquence, secret...) pour franchir 80. Seul un outil CRITICAL jamais
# utilisé par la personne (40 + 50) est bloqué.
ANOMALY_MIN_SCORE = 0.5           # en dessous, le score ML est ignoré
ANOMALY_POINTS_MAX = 40           # points à anomaly_score = 1.0 (voir calibrage ci-dessous)

# Seuils de décision (documentés dans le README).
MONITOR_THRESHOLD = 30    # 30-59 : autorisé mais journalisé "à surveiller"
CONFIRM_THRESHOLD = 60    # 60-79 : confirmation humaine
BLOCK_THRESHOLD = 80      # 80+   : blocage


@dataclass
class Signal:
    name: str
    points: int
    detail: str
    hard_block: bool = False
    floor: Decision | None = None   # Decision.CONFIRM = plancher


def anomaly_points(anomaly_score: float | None) -> int:
    if anomaly_score is None or anomaly_score < ANOMALY_MIN_SCORE:
        return 0
    return round(anomaly_score * ANOMALY_POINTS_MAX)


def score_to_level(score: int) -> RiskLevel:
    if score >= BLOCK_THRESHOLD:
        return RiskLevel.CRITICAL
    if score >= CONFIRM_THRESHOLD:
        return RiskLevel.HIGH
    if score >= MONITOR_THRESHOLD:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


_LEVEL_ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]


def max_level(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    return a if _LEVEL_ORDER.index(a) >= _LEVEL_ORDER.index(b) else b


def combine(signals: list[Signal]) -> tuple[int, Decision, bool]:
    """Retourne (score 0-100, décision, monitored)."""
    if any(s.hard_block for s in signals):
        return 100, Decision.BLOCK, False

    score = min(100, sum(s.points for s in signals))

    if score >= BLOCK_THRESHOLD:
        decision = Decision.BLOCK
    elif score >= CONFIRM_THRESHOLD:
        decision = Decision.CONFIRM
    else:
        decision = Decision.ALLOW

    if decision == Decision.ALLOW and any(s.floor == Decision.CONFIRM for s in signals):
        decision = Decision.CONFIRM

    monitored = decision == Decision.ALLOW and score >= MONITOR_THRESHOLD
    return score, decision, monitored
