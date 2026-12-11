"""
Orchestre le module Security Analyst : règles -> MITRE -> narration -> incidents.
"""

import uuid

from analyst.models import LogEvent, Incident
from analyst.rules import run_all_detections
from analyst.mitre import get_severity_info
from analyst.mitre_rag import find_best_technique
from analyst.narrator import generate_narrative


def analyze_logs(events: list[LogEvent], known_ips: set[str] | None = None) -> list[Incident]:
    detections = run_all_detections(events, known_ips)
    incidents = []

    for d in detections:
        severity_info = get_severity_info(d.detection_type)

        # La technique MITRE est retrouvée par similarité (RAG) à partir
        # du type de détection et des preuves, plutôt que codée en dur.
        # Le libellé du type de détection est répété : sans cela, une phrase de preuve comme
        # "une connexion réussie a suivi ces échecs" attirait le brute force vers T1078
        # (Valid Accounts) au lieu de T1110. Mesuré : 3/4 -> 4/4 types correctement rattachés.
        label = severity_info["type_label"]
        query_text = f"{label}. {label}. {label}. " + " ".join(d.evidence)
        best_match = find_best_technique(query_text, top_k=1)[0]

        narrative = generate_narrative(
            type_label=severity_info["type_label"],
            mitre_id=best_match["mitre_id"],
            mitre_name=best_match["mitre_name"],
            user=d.user,
            ip=d.ip,
            evidence=d.evidence,
        )

        incidents.append(Incident(
            incident_id=f"INC-{uuid.uuid4().hex[:6].upper()}",
            type=severity_info["type_label"],
            severity=severity_info["severity"],
            mitre_id=best_match["mitre_id"],
            mitre_name=best_match["mitre_name"],
            user=d.user,
            ip=d.ip,
            evidence=d.evidence,
            recommendations=severity_info["recommendations"],
            narrative=narrative,
        ))

    return incidents
