"""Installed in the isolated IDAUSR/plugins directory."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from host import FreeMCPPlugin


def PLUGIN_ENTRY():
    return FreeMCPPlugin()
