"""Tiny settings store: only the last opened vault path (never secrets)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


def settings_path() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "LakayShelter" / "settings.json"
    return Path.home() / ".lakayshelter" / "settings.json"


def load_last_vault() -> Path | None:
    try:
        data = json.loads(settings_path().read_text(encoding="utf-8"))
        value = data.get("last_vault") if isinstance(data, dict) else None
        if not isinstance(value, str) or not value:
            return None
        path = Path(value)
        return path if path.exists() else None
    except (OSError, ValueError):
        return None


def save_last_vault(path: Path) -> None:
    target = settings_path()
    tmp_name = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix="settings.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"last_vault": str(path)}, f)
        os.replace(tmp_name, target)
        tmp_name = None
    except OSError:
        pass
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
