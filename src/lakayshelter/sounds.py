"""Retro sounds for message boxes (Windows only, silent everywhere else)."""

from __future__ import annotations

from importlib.resources import files

_FILES = {"success": "retro-success.wav", "error": "retro-error.wav"}


def play(kind: str) -> None:
    """Play the "success" or "error" sound. Never raises, never blocks."""
    try:
        name = _FILES.get(kind)
        if name is None:
            return
        import winsound  # only exists on Windows

        path = files("lakayshelter") / "assets" / "sounds" / name
        winsound.PlaySound(
            str(path),
            winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_NODEFAULT,
        )
    except Exception:
        pass
