import sys
from pathlib import Path

import pytest

from lakayshelter import sounds

SOUNDS = Path(__file__).resolve().parent.parent / "src" / "lakayshelter" / "assets" / "sounds"


class FakeWinsound:
    SND_FILENAME = 0x20000
    SND_ASYNC = 0x1
    SND_NODEFAULT = 0x2

    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def PlaySound(self, path, flags):
        if self.fail:
            raise RuntimeError("boom")
        self.calls.append((path, flags))


def test_wav_files_exist_and_are_riff():
    for name in ("retro-success.wav", "retro-error.wav"):
        assert (SOUNDS / name).read_bytes()[:4] == b"RIFF", name


def test_play_without_winsound_is_silent(monkeypatch):
    monkeypatch.setitem(sys.modules, "winsound", None)  # import raises ImportError
    sounds.play("success")
    sounds.play("error")


@pytest.mark.parametrize("kind,name", [("success", "retro-success.wav"), ("error", "retro-error.wav")])
def test_play_calls_playsound(monkeypatch, kind, name):
    fake = FakeWinsound()
    monkeypatch.setitem(sys.modules, "winsound", fake)
    sounds.play(kind)
    assert len(fake.calls) == 1
    path, flags = fake.calls[0]
    assert Path(path).name == name
    assert flags == fake.SND_FILENAME | fake.SND_ASYNC | fake.SND_NODEFAULT


def test_play_swallows_exceptions(monkeypatch):
    monkeypatch.setitem(sys.modules, "winsound", FakeWinsound(fail=True))
    sounds.play("success")


def test_play_unknown_kind_is_silent(monkeypatch):
    fake = FakeWinsound()
    monkeypatch.setitem(sys.modules, "winsound", fake)
    sounds.play("nope")
    assert fake.calls == []
