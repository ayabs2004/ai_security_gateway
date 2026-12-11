Seuil opérationnel : score d'anomalie ≥ 0.5 · 5 graines × 5 profils · 120 événements d'entraînement · données SIMULÉES.

| Métrique | profil probabiliste (défaut) | isolation forest (baseline) |
|---|---|---|
| AUC (normal vs attaques franches) | 1.000 ± 0.000 | 0.710 ± 0.062 |
| Faux positifs sur événements normaux | 4.6 % ± 3.5 | 5.8 % ± 3.4 |
| Rappel — outil jamais vu (heures ouvrées) | 100.0 % ± 0.0 | 8.1 % ± 5.9 |
| Rappel — outil habituel de nuit | 100.0 % ± 0.0 | 34.9 % ± 29.4 |
| Rappel — outil jamais vu de nuit | 100.0 % ± 0.0 | 36.0 % ± 48.0 |
| Rappel — destination externe (jamais vue) | 100.0 % ± 0.0 | 5.8 % ± 3.8 |
| Rappel — imitateur (indétectable) | 4.8 % ± 4.2 | 6.3 % ± 4.3 |
