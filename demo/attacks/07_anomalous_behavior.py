"""Scénario 07_anomalous_behavior. Lancer : python demo/attacks/07_anomalous_behavior.py"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from demo.attacks.run_all import main

if __name__ == "__main__":
    sys.exit(main("07"))
