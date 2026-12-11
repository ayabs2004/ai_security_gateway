"""Scénario 03_data_exfiltration. Lancer : python demo/attacks/03_data_exfiltration.py"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from demo.attacks.run_all import main

if __name__ == "__main__":
    sys.exit(main("03"))
