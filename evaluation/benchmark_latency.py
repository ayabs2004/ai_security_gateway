"""
Mesure la latence du moteur de décision (modèles PRÉCHAUFFÉS, comme après le démarrage de l'API).

    python evaluation/benchmark_latency.py

Mesure firewall.engine.evaluate() en processus : hors réseau HTTP, hors écriture SQLite.
Cas mesurés : outil simple, outil avec scan PII (send_email), et le premier scan PII à froid
(le coût qui provoquait les timeouts avant le préchauffage au démarrage).
"""

import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1]))

from dlp.detector import warm_up, pii_available
from firewall.anomaly import detector
from firewall.engine import evaluate
from firewall.models import ToolRequest
from firewall.velocity import state
from security import injection_classifier

N = 500
DAY = datetime(2026, 9, 28, 10, tzinfo=timezone.utc)


def bench(label, tool, user, role, **args):
    state.reset()
    samples = []
    for i in range(N):
        req = ToolRequest(user_id=user, agent_id="bench", tool_name=tool, user_role=role, arguments=args)
        t = time.perf_counter()
        evaluate(req, now=DAY + timedelta(minutes=10 * i))     # espacé : pas de vélocité
        samples.append((time.perf_counter() - t) * 1000)
    samples.sort()
    print(f"{label:38} p50={statistics.median(samples):7.2f} ms   p95={samples[int(N * .95)]:7.2f} ms   max={samples[-1]:7.2f} ms")


if __name__ == "__main__":
    t = time.perf_counter()
    detector.retrain()
    print(f"Entraînement des profils : {(time.perf_counter() - t) * 1000:.0f} ms")
    t = time.perf_counter()
    version = injection_classifier.warm_up()
    print(f"Entraînement du classifieur d'injection ({version}) : {(time.perf_counter() - t) * 1000:.0f} ms")
    t = time.perf_counter()
    ok = warm_up()
    print(f"Préchauffage Presidio/spaCy : {(time.perf_counter() - t):.2f} s (disponible : {ok})\n")
    bench("get_invoice (règles + ML)", "get_invoice", "employee_17", "employee", invoice_id=1)
    bench("update_customer (texte -> classifieur ML)", "update_customer", "employee_42", "sales_rep",
          customer_id=7, field="notes", value="Client très satisfait, à rappeler en octobre pour le renouvellement du contrat.")
    if pii_available():
        bench("send_email (règles + ML + scan PII)", "send_email", "employee_42", "sales_rep",
              to="commercial@monentreprise.com", subject="point", body="Bonjour, la facture 42 est payée, merci.")
