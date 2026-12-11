"""
Génère l'explication humaine d'un incident.

IMPORTANT : le LLM ne voit JAMAIS les logs bruts et ne décide JAMAIS
si une attaque a eu lieu. Il reçoit uniquement des faits déjà établis
par le moteur de règles (rules.py) et la fiche MITRE (mitre.py), et se
contente de les rédiger en langage naturel. Ça élimine le risque
d'hallucination sur l'existence d'une attaque.

Si aucune clé API n'est configurée (variable d'environnement
ANTHROPIC_API_KEY), on utilise un template texte simple à la place —
le module reste 100% fonctionnel sans clé, juste avec un phrasé moins
naturel.
"""

import os

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")


def _template_narrative(type_label: str, user: str, ip: str, evidence: list[str]) -> str:
    evidence_str = " ; ".join(evidence)
    return (
        f"Un incident de type '{type_label}' a été détecté pour l'utilisateur '{user}' "
        f"depuis l'IP {ip}. Preuves : {evidence_str}."
    )


def _llm_narrative(type_label: str, mitre_id: str, mitre_name: str,
                    user: str, ip: str, evidence: list[str]) -> str:
    """Appelle l'API Anthropic pour rédiger une explication plus naturelle."""
    import requests

    evidence_str = "\n".join(f"- {e}" for e in evidence)
    prompt = (
        f"Tu es un analyste en cybersécurité. Rédige en français, en 2-3 phrases "
        f"concises et factuelles, l'explication d'un incident de sécurité pour "
        f"un rapport destiné à une PME. Ne fais AUCUNE supposition au-delà des "
        f"preuves fournies. N'invente aucun détail.\n\n"
        f"Type d'incident : {type_label}\n"
        f"Technique MITRE ATT&CK : {mitre_id} - {mitre_name}\n"
        f"Utilisateur concerné : {user}\n"
        f"IP source : {ip}\n"
        f"Preuves :\n{evidence_str}"
    )

    try:
        response = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": "claude-sonnet-4-6",
                "max_tokens": 300,
                "messages": [{"role": "user", "content": prompt}],
            },
            timeout=10,
        )
        response.raise_for_status()
        data = response.json()
        return "".join(
            block["text"] for block in data["content"] if block["type"] == "text"
        ).strip()
    except Exception:
        # En cas d'erreur API, on retombe sur le template plutôt que de planter
        return _template_narrative(type_label, user, ip, evidence)


def generate_narrative(type_label: str, mitre_id: str, mitre_name: str,
                        user: str, ip: str, evidence: list[str]) -> str:
    if ANTHROPIC_API_KEY:
        return _llm_narrative(type_label, mitre_id, mitre_name, user, ip, evidence)
    return _template_narrative(type_label, user, ip, evidence)
