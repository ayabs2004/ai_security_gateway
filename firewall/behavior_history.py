"""
Génère un historique de comportement "normal" par utilisateur/agent.

Données fictives (comme le reste de la démo), mais construites pour
ressembler à un vrai historique : chaque profil a des habitudes
cohérentes (outils utilisés, heures de travail), pour que le modèle
de détection d'anomalies ait quelque chose de réaliste à apprendre.
"""

import random

# Profils de comportement "normal" par utilisateur fictif
USER_PROFILES = {
    "employee_17": {
        "role": "employee",
        "agent_id": "invoice_agent",
        "usual_tools": ["get_invoice", "get_customer"],
        "usual_hours": range(8, 18),  # 8h-18h
    },
    "employee_42": {
        "role": "sales_rep",
        "agent_id": "customer_agent",
        "usual_tools": ["get_customer", "update_customer", "get_invoice", "send_email"],
        "tool_weights": [0.35, 0.25, 0.2, 0.2],
        "usual_hours": range(9, 19),
    },
    "employee_08": {
        "role": "employee",
        "agent_id": "customer_agent",
        "usual_tools": ["get_customer", "send_email"],
        "usual_hours": range(8, 17),
    },
    "manager_05": {
        "role": "manager",
        "agent_id": "customer_agent",
        "usual_tools": ["get_invoice", "get_customer", "update_customer", "send_email"],
        "usual_hours": range(8, 19),
    },
    "admin_01": {
        "role": "admin",
        "agent_id": "admin_agent",
        # Un admin fait AUSSI, plus rarement, des exports/suppressions (toujours confirmés).
        "usual_tools": ["get_invoice", "get_customer", "update_customer",
                        "send_email", "export_database", "delete_customer"],
        "tool_weights": [0.28, 0.28, 0.18, 0.1, 0.09, 0.07],
        "usual_hours": range(9, 18),
    },
}


def generate_history(n_events_per_user: int = 120, seed: int = 42) -> list[dict]:
    """
    Génère n_events_per_user événements "normaux" pour chaque profil,
    répartis sur les heures habituelles de chacun.
    """
    rng = random.Random(seed)
    history = []

    for user_id, profile in USER_PROFILES.items():
        for _ in range(n_events_per_user):
            hour = rng.choice(list(profile["usual_hours"]))
            weights = profile.get("tool_weights")
            tool = (rng.choices(profile["usual_tools"], weights=weights)[0]
                    if weights else rng.choice(profile["usual_tools"]))
            history.append({
                "user_id": user_id,
                "agent_id": profile["agent_id"],
                "tool_name": tool,
                "user_role": profile["role"],
                "hour": hour,
            })

    return history
