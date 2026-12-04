import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"

FORBIDDEN = ("socket", "ssl", "http", "urllib")


def test_engine_imports_no_network_module():
    code = (
        "import sys, lakayshelter.vault, lakayshelter.validation, "
        "lakayshelter.crypto, lakayshelter.storage\n"
        f"forbidden = {FORBIDDEN!r}\n"
        "print(sorted(m for m in sys.modules "
        "if any(m == n or m.startswith(n + '.') for n in forbidden)))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(SRC)},
        check=True,
    )
    assert out.stdout.strip() == "[]"
