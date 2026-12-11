"""
Orchestre le scan complet : secrets -> PII -> décision -> anonymisation si besoin.

Deux catégories de données sensibles :
  * SECRETS (clés API, tokens, clés privées, chaînes de connexion) : toujours BLOCK.
  * PII (Presidio) : ALLOW / SANITIZE / BLOCK selon dlp/policy.py.
Si Presidio/spaCy est indisponible, le scan de secrets continue de fonctionner.
"""

from collections import Counter

from dlp.models import ScanRequest, ScanResponse, EntityCount, DlpAction
from dlp.detector import detect_pii, anonymize, pii_available
from dlp.policy import decide_action
from security.secret_scanner import scan_secrets


def scan(request: ScanRequest) -> ScanResponse:
    secrets = scan_secrets(request.content)
    if secrets:
        kinds = sorted({s.type for s in secrets})
        return ScanResponse(
            pii_detected=False, entities_found=[], total_entities=0,
            sensitivity_score="HIGH", action=DlpAction.BLOCK, sanitized_content="",
            reason=f"Secret(s) détecté(s) ({', '.join(kinds)}) : contenu bloqué, rien ne part.",
            secrets_found=kinds,
        )

    if not pii_available():
        return ScanResponse(
            pii_detected=False, entities_found=[], total_entities=0,
            sensitivity_score="LOW", action=DlpAction.ALLOW, sanitized_content=request.content,
            reason="Scan PII indisponible (Presidio/spaCy non installé) : seuls les secrets ont été vérifiés.",
        )

    entities = detect_pii(request.content)
    action, sensitivity, reason = decide_action(entities)

    if action == DlpAction.BLOCK:
        sanitized_content = ""
    elif action == DlpAction.SANITIZE:
        sanitized_content = anonymize(request.content, entities)
    else:
        sanitized_content = request.content

    counts = Counter(e["entity_type"] for e in entities)
    return ScanResponse(
        pii_detected=len(entities) > 0,
        entities_found=[EntityCount(entity_type=t, count=c) for t, c in counts.items()],
        total_entities=len(entities), sensitivity_score=sensitivity, action=action,
        sanitized_content=sanitized_content, reason=reason,
    )
