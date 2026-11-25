"""Single-command runner for Reachability application server."""

import sys
import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parent

# If executed with system Python instead of project .venv, re-execute with .venv Python
_VENV_PYTHON = _ROOT / ".venv" / "Scripts" / "python.exe"
if _VENV_PYTHON.exists() and Path(sys.executable).resolve() != _VENV_PYTHON.resolve():
    try:
        proc = subprocess.run([str(_VENV_PYTHON), str(Path(__file__).resolve())] + sys.argv[1:], cwd=str(_ROOT))
        sys.exit(proc.returncode)
    except KeyboardInterrupt:
        sys.exit(0)

# Ensure root directory is on PYTHONPATH
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import uvicorn
from src.db import ping


def main() -> None:
    """Launch the FastAPI server and interactive UI."""
    db_status = "ONLINE (Neo4j Connected)" if ping() else "OFFLINE (Simulated Graph Mode Enabled)"

    print("\n" + "=" * 65)
    print("   REACHABILITY // AUTONOMOUS GRAPH INCIDENT COMMAND")
    print("=" * 65)
    print(f" * Database Backend : {db_status}")
    print(" * Web Application  : http://localhost:8000")
    print(" * OpenAPI Docs     : http://localhost:8000/docs")
    print("=" * 65 + "\n")

    uvicorn.run("src.api.app:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    main()
