from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "eval" / "test_set.json"
SCORER = ROOT / "data" / "score.py"

command = [
    sys.executable,
    str(SCORER),
    "--tasks",
    str(TASKS),
]

result = subprocess.run(command, cwd=ROOT)
raise SystemExit(result.returncode)
