"""Scénario 01_normal_agent. Lancer : python demo/attacks/01_normal_agent.py"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from demo.attacks.run_all import main

if __name__ == "__main__":
    sys.exit(main("01"))
