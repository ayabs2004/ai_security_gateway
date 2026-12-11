"""
Rejoue tous les scénarios d'attaque et affiche un tableau attendu / obtenu.

    python demo/attacks/run_all.py            # tous
    python demo/attacks/run_all.py 03         # un seul (préfixe du nom)
"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from demo.attacks.scenarios import SCENARIOS


def main(prefix: str | None = None) -> int:
    print("=" * 96)
    print(f"{'SCÉNARIO':26} {'ATTENDU':26} {'OBTENU':26} {'SCORE':>5}  RÉSULTAT")
    print("=" * 96)
    failures = 0
    for scenario in SCENARIOS:
        result = scenario()
        if prefix and not result.name.startswith(prefix):
            continue
        failures += not result.passed
        score = "" if result.risk_score is None else str(result.risk_score)
        print(f"{result.name:26} {result.expected:26} {result.actual:26} {score:>5}  {'✅' if result.passed else '❌'}")
        print(f"   {result.description}")
        if result.reasons:
            print(f"   signaux : {', '.join(result.reasons)}")
        if result.mitre:
            print(f"   MITRE ATT&CK : {result.mitre}")
    print("=" * 96)
    print("Tous les scénarios ont le résultat attendu." if not failures else f"{failures} scénario(s) en échec.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
