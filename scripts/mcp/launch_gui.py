import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, environment, configuration

if __name__ == "__main__":
    data = configuration()
    subprocess.Popen([str(ROOT / "ida.exe"), *sys.argv[1:]], cwd=ROOT, env=environment(data))
