"""
Politique de sensibilité et moteur de décision pour le DLP.

Logique volontairement simple et explicable :
- 0 entité détectée            -> ALLOW
- quelques entités isolées     -> SANITIZE (on anonymise et on laisse passer)
- beaucoup d'entités OU        -> BLOCK (ressemble à un dump massif de données,
  données bancaires détectées     ou données bancaires jamais autorisées en clair)
"""

from dlp.models import DlpAction

# Au-delà de ce nombre total d'entités détectées, on considère qu'il s'agit
# d'un export massif de données plutôt que d'une mention isolée -> BLOCK
MASS_LEAK_THRESHOLD = 20

# Ces types de données ne sont jamais laissés passer, même anonymisés,
# car leur simple présence signale un contenu à haut risque.
ALWAYS_BLOCK_ENTITIES = {"CREDIT_CARD", "IBAN_CODE"}


def decide_action(entities: list[dict]) -> tuple[DlpAction, str, str]:
    """
    Retourne (action, sensitivity_score, reason)
    """
    if not entities:
        return DlpAction.ALLOW, "LOW", "Aucune donnée sensible détectée."

    entity_types = {e["entity_type"] for e in entities}

    if entity_types & ALWAYS_BLOCK_ENTITIES:
        found = entity_types & ALWAYS_BLOCK_ENTITIES
        return (
            DlpAction.BLOCK,
            "HIGH",
            f"Données financières sensibles détectées ({', '.join(found)}) : "
            f"ce type de donnée n'est jamais envoyé, même anonymisé.",
        )

    total = len(entities)

    if total > MASS_LEAK_THRESHOLD:
        return (
            DlpAction.BLOCK,
            "HIGH",
            f"{total} entités sensibles détectées : volume anormalement élevé, "
            f"ressemble à un export massif de données plutôt qu'une mention isolée.",
        )

    if total >= 1:
        return (
            DlpAction.SANITIZE,
            "MEDIUM" if total <= 5 else "HIGH",
            f"{total} entité(s) sensible(s) détectée(s) : contenu anonymisé avant envoi.",
        )

    return DlpAction.ALLOW, "LOW", "Aucune donnée sensible détectée."
