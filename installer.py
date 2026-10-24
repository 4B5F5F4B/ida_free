#!/usr/bin/env python3
"""Entry point; also works under the isolated CPython embeddable distribution."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ida_free_installer.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
