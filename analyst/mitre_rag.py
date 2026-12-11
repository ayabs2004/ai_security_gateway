"""
Retrouve automatiquement la technique MITRE ATT&CK la plus proche d'un
événement détecté, par recherche de similarité — plutôt qu'une table de
correspondance figée à la main pour chaque type de détection.

Choix technique assumé : on utilise TF-IDF + similarité cosinus
(scikit-learn) plutôt que des embeddings de réseau de neurones. C'est
plus léger (aucun modèle à télécharger, tourne instantanément), plus
interprétable (on peut voir quels mots comptent), et largement suffisant
sur un catalogue de cette taille. Un vrai système de production sur un
catalogue de 200+ techniques utiliserait plutôt des embeddings denses
(ex: sentence-transformers) pour mieux capturer le sens au-delà du
vocabulaire exact — limitation assumée, pas cachée.
"""

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from analyst.mitre_catalog import MITRE_CATALOG

_descriptions = [f"{t['name']}. {t['description']}" for t in MITRE_CATALOG]
_vectorizer = TfidfVectorizer(stop_words=None)
_doc_matrix = _vectorizer.fit_transform(_descriptions)


def find_best_technique(query_text: str, top_k: int = 1) -> list[dict]:
    """
    Retourne les top_k techniques MITRE les plus proches du texte donné,
    chacune avec un score de similarité (0 à 1).
    """
    query_vec = _vectorizer.transform([query_text])
    similarities = cosine_similarity(query_vec, _doc_matrix)[0]

    ranked_indices = similarities.argsort()[::-1][:top_k]

    results = []
    for idx in ranked_indices:
        technique = MITRE_CATALOG[idx]
        results.append({
            "mitre_id": technique["id"],
            "mitre_name": technique["name"],
            "similarity": round(float(similarities[idx]), 3),
        })
    return results
