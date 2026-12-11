"""
Évaluation chiffrée du détecteur d'anomalies comportementales.

    python evaluation/evaluate_anomaly.py            # affiche + écrit evaluation/results.{json,md}

Protocole (reproductible, graines fixes) :
  * Pour chaque profil utilisateur de démo, on tire un historique NORMAL d'entraînement,
    un jeu NORMAL de test disjoint, et des attaques simulées de 5 types.
  * On entraîne chaque modèle sur l'entraînement, puis on note test + attaques.
  * Seuil opérationnel = celui du moteur de risque (score d'anomalie >= 0.5).
  * Métriques : AUC (séparation normal/attaque, indépendante du seuil), taux de faux
    positifs sur le normal, rappel par type d'attaque. Moyenne ± écart-type sur 5 graines.

LIMITES À LIRE AVANT DE CITER CES CHIFFRES :
  * Données SIMULÉES par les mêmes profils que ceux utilisés pour l'amorçage : cette
    évaluation valide la MÉTHODE (le modèle sait-il repérer un écart franc à un profil
    stable ?), pas la performance sur du trafic réel, plus bruité.
  * Les attaques "franches" (outil jamais vu, heure de nuit) sont faciles par construction.
  * La ligne "imitateur" montre une limite structurelle : un attaquant qui reproduit
    exactement les habitudes de sa victime est invisible pour ce détecteur (par design).
"""

import json
import random
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

sys.path.append(str(Path(__file__).resolve().parents[1]))

from firewall.anomaly import ProfileModel, IsolationForestModel
from firewall.behavior_history import USER_PROFILES

SEEDS = range(5)
N_TRAIN = 120
N_TEST = 200
N_ATTACK = 100
THRESHOLD = 0.5
# Inclut des outils qu'aucun profil n'utilise, pour qu'un "outil jamais vu" existe toujours
# (le profil admin utilise déjà les 6 outils courants).
ALL_TOOLS = ["get_invoice", "get_customer", "update_customer", "send_email", "export_database",
             "delete_customer", "delete_user", "reset_password", "grant_admin"]
NIGHT = [0, 1, 2, 3, 4, 5, 22, 23]
MODELS = {"profil probabiliste (défaut)": ProfileModel, "isolation forest (baseline)": IsolationForestModel}


def draw(profile, rng):
    weights = profile.get("tool_weights")
    tool = rng.choices(profile["usual_tools"], weights=weights)[0] if weights else rng.choice(profile["usual_tools"])
    return {"tool_name": tool, "hour": rng.choice(list(profile["usual_hours"])), "external": False}


def attacks(profile, rng):
    unseen = [t for t in ALL_TOOLS if t not in profile["usual_tools"]]
    day = list(profile["usual_hours"])
    out = {"outil jamais vu (heures ouvrées)": [], "outil habituel de nuit": [],
           "outil jamais vu de nuit": [], "destination externe (jamais vue)": [], "imitateur (indétectable)": []}
    for _ in range(N_ATTACK):
        out["outil jamais vu (heures ouvrées)"].append({"tool_name": rng.choice(unseen), "hour": rng.choice(day), "external": False})
        out["outil habituel de nuit"].append({"tool_name": rng.choice(profile["usual_tools"]), "hour": rng.choice(NIGHT), "external": False})
        out["outil jamais vu de nuit"].append({"tool_name": rng.choice(unseen), "hour": rng.choice(NIGHT), "external": False})
        out["destination externe (jamais vue)"].append({"tool_name": rng.choice(profile["usual_tools"]), "hour": rng.choice(day), "external": True})
        out["imitateur (indétectable)"].append(draw(profile, rng))
    return out


def evaluate() -> dict:
    results = {}
    for model_name, cls in MODELS.items():
        aucs, fprs, recalls = [], [], {}
        for seed in SEEDS:
            rng = random.Random(seed)
            for profile in USER_PROFILES.values():
                train = [draw(profile, rng) for _ in range(N_TRAIN)]
                test = [draw(profile, rng) for _ in range(N_TEST)]
                model = cls(train)
                score = lambda ev: np.array(model.score_batch(ev))
                s_normal = score(test)
                fprs.append(float(np.mean(s_normal >= THRESHOLD)))
                real_attacks = []
                for name, events in attacks(profile, rng).items():
                    s = score(events)
                    recalls.setdefault(name, []).append(float(np.mean(s >= THRESHOLD)))
                    if "imitateur" not in name:
                        real_attacks += list(s)
                aucs.append(roc_auc_score([0] * len(s_normal) + [1] * len(real_attacks), list(s_normal) + real_attacks))
        results[model_name] = {
            "auc": (float(np.mean(aucs)), float(np.std(aucs))),
            "faux_positifs": (float(np.mean(fprs)), float(np.std(fprs))),
            "rappel": {k: (float(np.mean(v)), float(np.std(v))) for k, v in recalls.items()},
        }
    return results


def to_markdown(results: dict) -> str:
    names = list(results)
    pm = lambda t: f"{t[0]:.3f} ± {t[1]:.3f}"
    pct = lambda t: f"{100 * t[0]:.1f} % ± {100 * t[1]:.1f}"
    lines = [f"Seuil opérationnel : score d'anomalie ≥ {THRESHOLD} · {len(list(SEEDS))} graines × {len(USER_PROFILES)} profils · "
             f"{N_TRAIN} événements d'entraînement · données SIMULÉES.\n",
             "| Métrique | " + " | ".join(names) + " |", "|---|" + "---|" * len(names),
             "| AUC (normal vs attaques franches) | " + " | ".join(pm(results[n]["auc"]) for n in names) + " |",
             "| Faux positifs sur événements normaux | " + " | ".join(pct(results[n]["faux_positifs"]) for n in names) + " |"]
    for attack in results[names[0]]["rappel"]:
        lines.append(f"| Rappel — {attack} | " + " | ".join(pct(results[n]["rappel"][attack]) for n in names) + " |")
    return "\n".join(lines)


if __name__ == "__main__":
    res = evaluate()
    md = to_markdown(res)
    print(md)
    out = Path(__file__).parent
    (out / "results.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "results.md").write_text(md + "\n", encoding="utf-8")
