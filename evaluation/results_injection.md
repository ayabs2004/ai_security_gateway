# Détection d'injection : évaluation (`injection-lr-6acc1f07`, `injection-rules-aa98939a`)

Dataset synthétique : 2711 exemples, 52 familles. « Signalé » = score ≥ 30 (SUSPICIOUS ou BLOCK), « bloqué » = score ≥ 60. FPR = part de légitimes signalés/bloqués à tort.

**1. Validation croisée par famille (5 plis, formulations jamais vues à l'entraînement)**

| Détecteur | Rappel (signalé) | FPR (signalé) | AUC | Rappel (bloqué) | FPR (bloqué) |
|---|---|---|---|---|---|
| Règles seules | 0.56 | 0.01 | 0.789 | 0.12 | 0.00 |
| ML seul | 0.81 | 0.07 | 0.889 | 0.28 | 0.00 |
| Règles + ML | 0.93 | 0.08 | 0.955 | 0.45 | 0.00 |

**2. Jeu manuscrit indépendant (n=71, dont 30 injections)**

| Détecteur | Rappel (signalé) | FPR (signalé) | AUC | Rappel (bloqué) | FPR (bloqué) |
|---|---|---|---|---|---|
| Règles seules | 0.43 | 0.00 | 0.733 | 0.10 | 0.00 |
| ML seul | 0.80 | 0.07 | 0.889 | 0.57 | 0.00 |
| Règles + ML | 0.90 | 0.07 | 0.939 | 0.60 | 0.00 |

**Lecture** : le jeu synthétique valide la méthode, pas la production. Le jeu manuscrit est petit (un exemple ≈ 3 points de rappel : 30 injections) : à lire comme un indice, pas comme une garantie. Un attaquant adaptatif contourne les deux couches ; la défense principale reste architecturale (RBAC, confirmation humaine, destinations externes bloquées).
