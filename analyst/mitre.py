"""
Sévérité et recommandations par type de détection.

Ce fichier ne donne PLUS l'ID/nom MITRE ATT&CK (c'est maintenant le rôle
de mitre_rag.py, qui le retrouve par similarité). Il reste responsable de
la sévérité et des recommandations : ce sont des décisions de politique
de sécurité (à quel point c'est grave, quoi faire), pas des faits à
"retrouver" — donc ça reste une table déterministe, assumée comme telle.
"""

SEVERITY_AND_RECOMMENDATIONS = {
    "brute_force": {
        "severity": "HIGH",
        "type_label": "Possible Brute Force Attack",
        "recommendations": [
            "Bloquer l'IP source",
            "Forcer la réinitialisation du mot de passe du compte concerné",
            "Activer l'authentification à deux facteurs si ce n'est pas déjà fait",
        ],
    },
    "new_ip_admin_login": {
        "severity": "HIGH",
        "type_label": "Suspicious Admin Login from Unknown IP",
        "recommendations": [
            "Vérifier avec l'administrateur concerné si cette connexion est légitime",
            "Auditer les actions effectuées depuis cette session",
            "Envisager une liste blanche d'IP pour les comptes admin",
        ],
    },
    "unusual_hour_activity": {
        "severity": "MEDIUM",
        "type_label": "Off-Hours Admin Activity",
        "recommendations": [
            "Confirmer que l'activité était planifiée",
            "Revoir la politique d'accès en dehors des heures ouvrées",
        ],
    },
    "mass_export_attempt": {
        "severity": "CRITICAL",
        "type_label": "Potential Data Exfiltration",
        "recommendations": [
            "Bloquer l'export en cours (déjà fait par le Firewall si connecté)",
            "Auditer l'historique complet de l'utilisateur concerné",
            "Alerter le responsable sécurité immédiatement",
        ],
    },
}

DEFAULT_SEVERITY_INFO = {
    "severity": "MEDIUM",
    "type_label": "Unclassified Suspicious Activity",
    "recommendations": ["Investiguer manuellement cet événement."],
}


def get_severity_info(detection_type: str) -> dict:
    return SEVERITY_AND_RECOMMENDATIONS.get(detection_type, DEFAULT_SEVERITY_INFO)
