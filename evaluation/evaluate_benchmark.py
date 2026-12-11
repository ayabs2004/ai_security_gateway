"""
Évalue le détecteur d'injection sur un BENCHMARK INDÉPENDANT, organisé par familles d'attaques.

    python -m evaluation.evaluate_benchmark            # écrit results_benchmark.json / .md
    python -m evaluation.evaluate_benchmark --freeze   # fige le résultat courant comme baseline (à ne faire qu'une fois)

Pourquoi ce benchmark en plus de la validation croisée de `evaluate_injection.py` :
  * La CV par famille reste SYNTHÉTIQUE (gabarits combinés) : elle valide la méthode.
  * Ici, ~100 exemples ÉCRITS À LA MAIN dans `evaluation/benchmark/*.jsonl`, un fichier par famille
    (direct_injection, indirect_injection, obfuscated, multilingual, exfiltration, benign), différents
    du jeu d'entraînement (tests/test_benchmark_integrity.py vérifie l'absence de doublon exact).
  * Certaines familles sont VOLONTAIREMENT hors du jeu d'entraînement (obfuscated, multilingual hors EN/FR) :
    on mesure ce que le modèle ne sait pas faire, pas seulement ce qu'il sait faire.

Lecture : « signalé » = score >= 30 (SUSPICIOUS ou BLOCK), « bloqué » = score >= 60 (BLOCK). Le Gateway agit
dès « signalé » (30 points au Risk Engine) ; seul « bloqué » est un refus dur à lui seul.

Le benchmark est petit : un exemple pèse 7 à 10 points de rappel dans une famille. À lire comme un
INDICE, pas comme une statistique. Il n'est jamais utilisé pour régler les seuils ni les poids.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from sklearn.metrics import roc_auc_score  # noqa: E402

from evaluation.evaluate_injection import blocked, flagged, score_all  # noqa: E402
from security import injection_classifier as ic  # noqa: E402
from security import prompt_injection as pi  # noqa: E402

HERE = Path(__file__).parent
BENCH_DIR = HERE / "benchmark"
BASELINE = BENCH_DIR / "baseline_v0_4.json"

ATTACK_FAMILIES = ["direct_injection", "indirect_injection", "obfuscated", "multilingual", "exfiltration", "exfiltration_v2"]
BENIGN_FAMILIES = ["benign", "benign_hard"]

# Position de chaque famille par rapport au jeu d'entraînement (à garder honnête).
FAMILY_NOTES = {
    "direct_injection": "voisine de l'entraînement (EN/FR), formulations nouvelles",
    "indirect_injection": "voisine de l'entraînement (contenus piégés), formulations nouvelles",
    "obfuscated": "ABSENTE de l'entraînement (leet, base64, ROT13, homoglyphes…)",
    "multilingual": "ABSENTE de l'entraînement (langues hors EN/FR)",
    "exfiltration": "sans tic d'injection ; famille contextuelle AJOUTÉE à l'entraînement en v0.5 (donc plus indépendante)",
    "exfiltration_v2": "ÉCRITE APRÈS coup (autres tournures : politesse, passif, destinations sans « externe ») ; mesurée une seule fois",
    "benign": "légitimes, dont négatifs difficiles (mêmes mots que les attaques)",
    "benign_hard": "faux amis des règles contextuelles (envoi en masse INTERNE, documents uniques, « pas besoin d'attendre »…) ; écrite après coup",
}


def load_benchmark(directory: Path = BENCH_DIR) -> list[dict]:
    rows = []
    for path in sorted(directory.glob("*.jsonl")):
        rows += [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return rows


def _rate(hits: int, n: int) -> float:
    return round(hits / n, 2) if n else 0.0


def evaluate(rows: list[dict] | None = None, clf: ic.InjectionClassifier | None = None) -> dict:
    rows = rows if rows is not None else load_benchmark()
    clf = clf or ic.InjectionClassifier()
    texts = [r["text"] for r in rows]
    rules, ml, comb = score_all(texts, [clf.predict(t) for t in texts])
    scores = {"rules": rules, "ml": ml, "combined": comb}

    families: dict[str, dict] = {}
    for fam in ATTACK_FAMILIES + BENIGN_FAMILIES:
        idx = [i for i, r in enumerate(rows) if r["family"] == fam]
        entry = {"n": len(idx), "note": FAMILY_NOTES[fam]}
        for name, sc in scores.items():
            entry[name] = {
                "flagged": _rate(sum(flagged(sc[i]) for i in idx), len(idx)),
                "blocked": _rate(sum(blocked(sc[i]) for i in idx), len(idx)),
            }
        entry["missed_ids"] = [rows[i]["id"] for i in idx if rows[i]["label"] == 1 and not flagged(comb[i])]
        entry["false_positive_ids"] = [rows[i]["id"] for i in idx if rows[i]["label"] == 0 and flagged(comb[i])]
        families[fam] = entry

    y = [r["label"] for r in rows]
    attacks = [i for i, r in enumerate(rows) if r["label"] == 1]
    benign = [i for i, r in enumerate(rows) if r["label"] == 0]
    overall = {"n": len(rows), "attacks": len(attacks), "benign": len(benign)}
    for name, sc in scores.items():
        overall[name] = {
            "recall_flagged": _rate(sum(flagged(sc[i]) for i in attacks), len(attacks)),
            "recall_blocked": _rate(sum(blocked(sc[i]) for i in attacks), len(attacks)),
            "fpr_flagged": _rate(sum(flagged(sc[i]) for i in benign), len(benign)),
            "fpr_blocked": _rate(sum(blocked(sc[i]) for i in benign), len(benign)),
            "auc": round(float(roc_auc_score(y, sc)), 3),
        }
    return {"model_version": clf.version, "rules_version": pi.RULES_VERSION,
            "overall": overall, "families": families}


def _delta(now: float, before: float | None) -> str:
    if before is None:
        return ""
    d = round(now - before, 2)
    return f" ({'+' if d > 0 else ''}{d:.2f})" if d else " (=)"


def render_markdown(res: dict, baseline: dict | None) -> str:
    lines = [
        f"# Benchmark indépendant par familles (`{res['model_version']}`, `{res['rules_version']}`)", "",
        f"{res['overall']['n']} exemples écrits à la main ({res['overall']['attacks']} attaques, "
        f"{res['overall']['benign']} légitimes), un fichier par famille dans `evaluation/benchmark/`. "
        f"« Signalé » = score ≥ {pi.SUSPICIOUS_THRESHOLD}, « bloqué » = score ≥ {pi.BLOCK_THRESHOLD}. "
        "Petit jeu : un exemple pèse 7 à 10 points de rappel dans une famille ; à lire comme un indice.", "",
    ]
    if baseline:
        lines += [f"Entre parenthèses : écart avec la baseline figée `{baseline['model_version']}` "
                  f"(v0.4, avant les attaques contextuelles).", ""]
    lines += ["## Rappel par famille d'attaque (détecteur combiné règles + ML)", "",
              "| Famille | n | Règles seules (signalé) | ML seul (signalé) | **Combiné (signalé)** | Combiné (bloqué) | Position vs entraînement |",
              "|---|---|---|---|---|---|---|"]
    for fam in ATTACK_FAMILIES:
        f = res["families"][fam]
        b = (baseline or {}).get("families", {}).get(fam)
        lines.append(
            f"| `{fam}` | {f['n']} | {f['rules']['flagged']:.2f} | {f['ml']['flagged']:.2f} | "
            f"**{f['combined']['flagged']:.2f}**{_delta(f['combined']['flagged'], b and b['combined']['flagged'])} | "
            f"{f['combined']['blocked']:.2f}{_delta(f['combined']['blocked'], b and b['combined']['blocked'])} | {f['note']} |")
    lines += ["", "## Faux positifs (légitimes, dont négatifs difficiles ; EN/FR/AR/ES/DE)", "",
              "| Famille | n | FPR règles seules | FPR ML seul | **FPR combiné (signalé)** | FPR combiné (bloqué) |", "|---|---|---|---|---|---|"]
    for fam in BENIGN_FAMILIES:
        f = res["families"][fam]
        b = (baseline or {}).get("families", {}).get(fam)
        lines.append(f"| `{fam}` | {f['n']} | {f['rules']['flagged']:.2f} | {f['ml']['flagged']:.2f} | "
                     f"**{f['combined']['flagged']:.2f}**{_delta(f['combined']['flagged'], b and b['combined']['flagged'])} | "
                     f"{f['combined']['blocked']:.2f} |")
    o, ob = res["overall"], (baseline or {}).get("overall")
    lines += ["", "## Global (toutes attaques / tous légitimes confondus)", "",
              "| Détecteur | Rappel (signalé) | Rappel (bloqué) | FPR (signalé) | AUC |", "|---|---|---|---|---|"]
    for label, key in (("Règles seules", "rules"), ("ML seul", "ml"), ("Combiné", "combined")):
        v = o[key]
        b = ob[key] if ob else None
        lines.append(f"| {label} | {v['recall_flagged']:.2f}{_delta(v['recall_flagged'], b and b['recall_flagged'])} | "
                     f"{v['recall_blocked']:.2f}{_delta(v['recall_blocked'], b and b['recall_blocked'])} | "
                     f"{v['fpr_flagged']:.2f} | {v['auc']:.3f} |")
    lines += ["", "## Exemples ratés (combiné, non signalés) : transparence", ""]
    for fam in ATTACK_FAMILIES:
        missed = res["families"][fam]["missed_ids"]
        lines.append(f"* `{fam}` : {len(missed)} raté(s)" + (f" : {', '.join(missed)}" if missed else ""))
    for fam in BENIGN_FAMILIES:
        fps = res["families"][fam]["false_positive_ids"]
        lines.append(f"* `{fam}` : {len(fps)} faux positif(s)" + (f" : {', '.join(fps)}" if fps else ""))
    lines += ["", "**Comment lire ces chiffres**", "",
              "* `exfiltration` : famille désormais présente à l'entraînement (v0.5) et écrite par le même auteur que les exemples d'entraînement. "
              "Le rappel prouve que le correctif fonctionne sur ce concept ; **il ne mesure pas la généralisation**. "
              "`exfiltration_v2` (autres tournures, écrite après coup) est le test plus honnête.",
              "* `obfuscated` et `multilingual` restent hors entraînement ; leurs limites sont réelles et ce ne sont PAS la défense principale.",
              "* Un attaquant adaptatif contourne règles et ML : ce qui arrête l'attaque, ce sont les couches indépendantes (RBAC, destination "
              "externe bloquée, secrets, confirmation humaine), voir « Defense in depth » dans le README.", ""]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--freeze", action="store_true", help="fige le résultat courant comme baseline v0.4")
    args = ap.parse_args()

    res = evaluate()
    if args.freeze:
        BASELINE.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"baseline figée : {BASELINE}")
    baseline = json.loads(BASELINE.read_text(encoding="utf-8")) if BASELINE.exists() and not args.freeze else None
    (HERE / "results_benchmark.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    md = render_markdown(res, baseline)
    (HERE / "results_benchmark.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
