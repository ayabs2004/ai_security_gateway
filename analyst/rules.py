"""
Moteur de détection : purement déterministe (compteurs, seuils),
AUCUN appel LLM ici. C'est volontaire : on ne laisse jamais un LLM
"halluciner" une attaque à partir de logs bruts. Le LLM n'intervient
que plus tard (narrator.py) pour rédiger l'explication, sur des faits
déjà établis par ce moteur.
"""

from collections import defaultdict
from firewall.destinations import has_external_recipient
from analyst.models import LogEvent

# Seuils de détection (facilement ajustables)
BRUTE_FORCE_FAILURE_THRESHOLD = 5      # échecs de connexion avant alerte
UNUSUAL_HOUR_START = 22                 # 22h
UNUSUAL_HOUR_END = 6                    # 6h du matin


class RawDetection:
    def __init__(self, detection_type: str, user: str, ip: str, evidence: list[str]):
        self.detection_type = detection_type
        self.user = user
        self.ip = ip
        self.evidence = evidence


def detect_brute_force(events: list[LogEvent]) -> list[RawDetection]:
    """
    Détecte : plusieurs échecs de connexion suivis d'un succès,
    pour le même user/IP.
    """
    detections = []
    by_user_ip: dict[tuple, list[LogEvent]] = defaultdict(list)

    for e in events:
        if e.event_type in ("auth_failure", "auth_success"):
            by_user_ip[(e.user, e.ip)].append(e)

    for (user, ip), user_events in by_user_ip.items():
        user_events_sorted = sorted(user_events, key=lambda e: e.timestamp)
        failures = [e for e in user_events_sorted if e.event_type == "auth_failure"]
        has_success_after = any(
            e.event_type == "auth_success" for e in user_events_sorted
            if e.timestamp >= (failures[-1].timestamp if failures else "")
        )

        if len(failures) >= BRUTE_FORCE_FAILURE_THRESHOLD and has_success_after:
            detections.append(RawDetection(
                detection_type="brute_force",
                user=user,
                ip=ip,
                evidence=[
                    f"{len(failures)} tentatives de connexion échouées pour '{user}' depuis {ip}",
                    "Une connexion réussie a suivi ces échecs",
                ],
            ))

    return detections


def detect_new_ip_admin_login(events: list[LogEvent], known_ips: set[str]) -> list[RawDetection]:
    """
    Détecte : connexion admin réussie depuis une IP jamais vue auparavant.
    """
    detections = []
    for e in events:
        if e.event_type == "auth_success" and e.user == "admin" and e.ip not in known_ips:
            detections.append(RawDetection(
                detection_type="new_ip_admin_login",
                user=e.user,
                ip=e.ip,
                evidence=[
                    f"Connexion admin réussie depuis une IP inconnue : {e.ip}",
                    "Cette IP n'apparaît dans aucun historique de connexion légitime",
                ],
            ))
    return detections


def detect_unusual_hour_activity(events: list[LogEvent]) -> list[RawDetection]:
    """
    Détecte : action sensible (agent_tool_call destructive, auth_success admin)
    en dehors des heures ouvrées.
    """
    detections = []
    for e in events:
        try:
            hour = int(e.timestamp[11:13])
        except (IndexError, ValueError):
            continue

        is_unusual = hour >= UNUSUAL_HOUR_START or hour < UNUSUAL_HOUR_END
        is_sensitive = e.event_type == "auth_success" and e.user == "admin"

        if is_unusual and is_sensitive:
            detections.append(RawDetection(
                detection_type="unusual_hour_activity",
                user=e.user,
                ip=e.ip,
                evidence=[
                    f"Connexion admin à {e.timestamp[11:16]}, en dehors des heures ouvrées",
                ],
            ))
    return detections


def detect_mass_export_attempt(events: list[LogEvent]) -> list[RawDetection]:
    """
    Détecte : appel d'outil d'export vers une destination externe
    (croise avec les logs d'agent IA, ex: BLOCK côté firewall).
    """
    detections = []
    for e in events:
        if e.event_type == "agent_tool_call" and e.extra.get("tool_name") == "export_database":
            # Précédence corrigée : l'ancien `a and b or c or d` levait TypeError si
            # destination valait None, et ne testait `destination` que pour "gmail".
            # On réutilise le parseur strict : toute destination hors domaine interne compte.
            destination = e.extra.get("destination") or ""
            if has_external_recipient(destination):
                detections.append(RawDetection(
                    detection_type="mass_export_attempt",
                    user=e.user,
                    ip=e.ip,
                    evidence=[
                        f"Tentative d'export de base de données vers '{destination}' (destination externe)",
                    ],
                ))
    return detections


def run_all_detections(events: list[LogEvent], known_ips: set[str] | None = None) -> list[RawDetection]:
    known_ips = known_ips or set()
    detections = []
    detections += detect_brute_force(events)
    detections += detect_new_ip_admin_login(events, known_ips)
    detections += detect_unusual_hour_activity(events)
    detections += detect_mass_export_attempt(events)
    return detections
