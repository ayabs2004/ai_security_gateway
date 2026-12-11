"""
Démo du Risk Engine comportemental : le même utilisateur, la même action, mais
à des heures et avec des habitudes différentes.

L'heure utilisée par le Gateway est celle du SERVEUR (un client ne peut plus la
falsifier). Pour pouvoir montrer "3 h du matin" à n'importe quelle heure, cette
démo tourne EN PROCESSUS avec une horloge simulée : aucun serveur à lancer.

    python demo/run_demo_anomaly.py
"""

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from firewall.engine import evaluate
from firewall.models import ToolRequest
from firewall.velocity import state

DAY = datetime(2026, 9, 28, 10, 0, tzinfo=timezone.utc)
NIGHT = datetime(2026, 9, 28, 3, 0, tzinfo=timezone.utc)

SCENARIOS = [
    ("✅ employee_17 fait son travail habituel (facture, 10 h)",
     "employee_17", "get_invoice", {"invoice_id": 12}, DAY),
    ("⚠️ employee_17 fait son travail habituel, mais à 3 h du matin",
     "employee_17", "get_invoice", {"invoice_id": 5}, NIGHT),
    ("🚨 employee_17 utilise à 3 h un outil qu'il n'a jamais utilisé, vers l'extérieur",
     "employee_17", "send_email", {"to": "client@test.com", "subject": "x", "body": "liste"}, NIGHT),
    ("❔ Utilisateur inconnu du modèle (pas d'historique = cold start)",
     "employee_999", "get_invoice", {"invoice_id": 1}, DAY),
]


def main() -> None:
    print("=" * 70)
    print("  DÉMO — Risk Engine : comportement habituel vs inhabituel")
    print("=" * 70)
    for label, user, tool, args, when in SCENARIOS:
        state.reset()
        r = evaluate(ToolRequest(user_id=user, agent_id="demo", tool_name=tool, user_role="employee",
                                 arguments=args), now=when)
        icon = {"ALLOW": "✅", "BLOCK": "⛔", "CONFIRM": "⚠️"}[r.decision.value]
        score = r.anomaly_score if r.anomaly_score is not None else "n/a (historique insuffisant)"
        print(f"\n{label}")
        print(f"  {icon} {r.decision.value} | score de risque {r.risk_score}/100 | anomalie ML : {score}"
              f"{' | surveillé' if r.monitored else ''}")
        for s in r.signals:
            if s.points:
                print(f"     +{s.points:3d}  {s.signal}")
    print("\n" + "=" * 70)
    print("Les signaux s'additionnent : une anomalie seule demande une confirmation, combinée à un envoi externe elle bloque.")
    print("=" * 70)


if __name__ == "__main__":
    main()
