"""
Structures de données du module Data Leak Prevention.
"""

from enum import Enum
from pydantic import BaseModel


class DlpAction(str, Enum):
    ALLOW = "ALLOW"
    SANITIZE = "SANITIZE"
    BLOCK = "BLOCK"


class ScanRequest(BaseModel):
    user_id: str | None = None  # ignoré : l'identité vient de la clé API
    content: str
    destination: str = "llm"  # ex: "llm", "external_api"...


class EntityCount(BaseModel):
    entity_type: str
    count: int


class ScanResponse(BaseModel):
    pii_detected: bool
    entities_found: list[EntityCount]
    total_entities: int
    sensitivity_score: str  # LOW / MEDIUM / HIGH
    action: DlpAction
    sanitized_content: str
    reason: str
    secrets_found: list[str] = []
