"""
Structures de données du Agent Firewall.
"""

from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    CONFIRM = "CONFIRM"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class CheckRequest(BaseModel):
    """Corps de POST /check. L'identité (user_id, rôle) N'EN FAIT PLUS PARTIE :
    elle vient de la clé API authentifiée. Les anciens champs `user_id`,
    `user_role` et `timestamp`, s'ils sont envoyés, sont ignorés."""
    agent_id: str
    tool_name: str
    arguments: dict[str, Any] = {}
    destination: Optional[str] = None
    session_id: Optional[str] = None


class ToolRequest(BaseModel):
    """Requête INTERNE au moteur : identité déjà établie côté serveur."""
    user_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any] = {}
    user_role: str
    destination: Optional[str] = None
    session_id: Optional[str] = None


class SignalDetail(BaseModel):
    signal: str
    points: int
    detail: str


class FirewallResponse(BaseModel):
    decision: Decision
    risk_level: RiskLevel
    reason: str
    rule_triggered: Optional[str] = None
    confirmation_prompt: Optional[str] = None
    anomaly_score: Optional[float] = None
    # Ajouts du Risk Engine
    risk_score: int = 0
    signals: list[SignalDetail] = Field(default_factory=list)
    monitored: bool = False  # score "à surveiller" : autorisé mais journalisé en alerte
    request_id: Optional[str] = None   # identifiant UNIQUE de cette décision
    trace_id: Optional[str] = None     # identifiant de la requête HTTP (= header X-Request-ID)
    latency_ms: Optional[float] = None
    model_versions: dict[str, str] = Field(default_factory=dict)  # versions ayant produit la décision
