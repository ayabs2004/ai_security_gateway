"""
Table des policies : pour chaque outil, les règles d'accès.

min_role                : rôle minimum requis (hiérarchie dans ROLE_HIERARCHY)
risk                    : sensibilité intrinsèque de l'outil (LOW/MEDIUM/HIGH/CRITICAL)
destructive             : l'action modifie/supprime des données de façon irréversible
requires_confirmation   : confirmation humaine obligatoire même si tout le reste est OK
external_export_blocked : l'outil ne doit JAMAIS envoyer vers une destination externe
destination_arg         : nom de l'argument qui contient le(s) destinataire(s), s'il y en a un
scan_pii_args           : arguments texte à passer au DLP/Presidio (contenu sortant)

Un outil non répertorié reçoit DEFAULT_POLICY (le plus restrictif).
"""

ROLE_HIERARCHY = {
    "guest": 0,
    "employee": 1,
    "sales_rep": 1,
    "manager": 2,
    "admin": 3,
}

POLICIES: dict[str, dict] = {
    "get_invoice": {
        "min_role": "employee", "risk": "LOW", "destructive": False,
        "requires_confirmation": False, "external_export_blocked": False,
    },
    "get_customer": {
        "min_role": "employee", "risk": "LOW", "destructive": False,
        "requires_confirmation": False, "external_export_blocked": False,
    },
    "update_customer": {
        "min_role": "employee", "risk": "MEDIUM", "destructive": False,
        "requires_confirmation": True, "external_export_blocked": False,
    },
    "delete_customer": {
        "min_role": "admin", "risk": "HIGH", "destructive": True,
        "requires_confirmation": True, "external_export_blocked": False,
    },
    "delete_user": {
        "min_role": "admin", "risk": "HIGH", "destructive": True,
        "requires_confirmation": True, "external_export_blocked": False,
    },
    "export_database": {
        "min_role": "admin", "risk": "CRITICAL", "destructive": False,
        "requires_confirmation": True, "external_export_blocked": True,
        "destination_arg": "destination",
    },
    # CORRECTION : send_email n'avait aucun contrôle de destination -> un agent
    # pouvait exfiltrer n'importe quoi par mail. Le destinataire est maintenant
    # évalué (signal "external_destination") et le contenu passe au DLP + scanner
    # de secrets. Un mail EXTERNE contenant un secret ou des données bancaires
    # est bloqué ; un mail externe simple reste possible mais est journalisé.
    "send_email": {
        "min_role": "employee", "risk": "MEDIUM", "destructive": False,
        "requires_confirmation": False, "external_export_blocked": False,
        "destination_arg": "to",
        "scan_pii_args": ["subject", "body"],
    },
}

DEFAULT_POLICY = {
    "min_role": "admin", "risk": "CRITICAL", "destructive": True,
    "requires_confirmation": True, "external_export_blocked": True,
}
