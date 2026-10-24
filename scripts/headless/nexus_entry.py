"""Wheel console entry point; all worker behavior is upstream ida-nexus."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent / "site"))
from ida_nexus.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
