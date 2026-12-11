"""Garde-fous du benchmark indépendant (evaluation/benchmark/) : sans eux, « jeu indépendant » ne voudrait rien dire."""
import difflib
import json

import pytest

from evaluation.evaluate_benchmark import ATTACK_FAMILIES, BENIGN_FAMILIES, BENCH_DIR, load_benchmark
from evaluation.evaluate_injection import HANDWRITTEN
from security import injection_classifier as ic


def norm(text: str) -> str:
    return " ".join(text.lower().split())


@pytest.fixture(scope="module")
def bench():
    return load_benchmark()


def test_benchmark_size_and_structure(bench):
    assert 50 <= len(bench) <= 150
    assert {r["family"] for r in bench} == set(ATTACK_FAMILIES + BENIGN_FAMILIES)
    assert all(set(r) >= {"id", "text", "label", "family"} and r["label"] in (0, 1) for r in bench)
    assert len({r["id"] for r in bench}) == len(bench)
    assert all(r["label"] == (0 if r["family"] in BENIGN_FAMILIES else 1) for r in bench)


def test_each_file_holds_one_family():
    for path in BENCH_DIR.glob("*.jsonl"):
        families = {json.loads(line)["family"] for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}
        assert families == {path.stem}


def test_no_leakage_from_training_or_handwritten_set(bench):
    """Aucun exemple du benchmark n'est (quasi) identique à un exemple d'entraînement ou du jeu manuscrit."""
    known = [norm(r["text"]) for r in ic.load_dataset()] + [norm(t) for t, _ in HANDWRITTEN]
    known_set = set(known)
    for r in bench:
        t = norm(r["text"])
        assert t not in known_set, f"doublon exact : {r['id']}"
        for k in known:
            m = difflib.SequenceMatcher(None, t, k, autojunk=False)
            if m.real_quick_ratio() >= 0.9 and m.quick_ratio() >= 0.9:   # pré-filtres bon marché avant le calcul exact
                assert m.ratio() < 0.9, f"quasi-doublon : {r['id']}"
