"""
Génère des logs simulés réalistes, avec des scénarios d'attaque
volontairement injectés dedans, pour pouvoir démontrer le module
Security Analyst sans dépendre de vrais logs d'entreprise.
"""

from analyst.models import LogEvent


def generate_brute_force_scenario() -> list[LogEvent]:
    events = []
    attacker_ip = "185.220.101.42"
    for i in range(7):
        events.append(LogEvent(
            timestamp=f"2026-09-23T09:{10 + i:02d}:00Z",
            event_type="auth_failure",
            user="admin",
            ip=attacker_ip,
        ))
    events.append(LogEvent(
        timestamp="2026-09-23T09:18:00Z",
        event_type="auth_success",
        user="admin",
        ip=attacker_ip,
    ))
    return events


def generate_normal_activity() -> list[LogEvent]:
    return [
        LogEvent(
            timestamp="2026-09-23T14:05:00Z",
            event_type="auth_success",
            user="employee_17",
            ip="192.168.1.42",
        ),
        LogEvent(
            timestamp="2026-09-23T14:10:00Z",
            event_type="agent_tool_call",
            user="employee_17",
            ip="192.168.1.42",
            extra={"tool_name": "get_invoice"},
        ),
    ]


def generate_exfiltration_scenario() -> list[LogEvent]:
    return [
        LogEvent(
            timestamp="2026-09-23T23:45:00Z",
            event_type="auth_success",
            user="admin",
            ip="192.168.1.99",
        ),
        LogEvent(
            timestamp="2026-09-23T23:47:00Z",
            event_type="agent_tool_call",
            user="admin",
            ip="192.168.1.99",
            extra={"tool_name": "export_database", "destination": "personal@gmail.com"},
        ),
    ]


def generate_full_demo_logs() -> list[LogEvent]:
    """Combine tous les scénarios pour la démo complète."""
    events = []
    events += generate_normal_activity()
    events += generate_brute_force_scenario()
    events += generate_exfiltration_scenario()
    return events


# IPs "connues" simulées, comme si elles avaient déjà été vues dans l'historique
KNOWN_IPS = {"192.168.1.42", "192.168.1.10", "192.168.1.11"}
