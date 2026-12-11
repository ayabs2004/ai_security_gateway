"""
Structures de données du module Security Analyst.
"""

from pydantic import BaseModel


class LogEvent(BaseModel):
    """Un événement de log brut (auth, firewall, agent IA...)."""
    timestamp: str
    event_type: str  # ex: "auth_failure", "auth_success", "agent_tool_call"
    user: str
    ip: str
    extra: dict = {}


class LogBatch(BaseModel):
    events: list[LogEvent]


class Incident(BaseModel):
    incident_id: str
    type: str
    severity: str  # LOW / MEDIUM / HIGH / CRITICAL
    mitre_id: str
    mitre_name: str
    user: str
    ip: str
    evidence: list[str]
    recommendations: list[str]
    narrative: str
