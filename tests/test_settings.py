import json

from lakayshelter import settings


def _setup(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))


def test_settings_roundtrip_and_only_path(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    vault = tmp_path / "a.vault"
    vault.write_bytes(b"x")
    settings.save_last_vault(vault)
    assert settings.load_last_vault() == vault
    data = json.loads(settings.settings_path().read_text(encoding="utf-8"))
    assert data == {"last_vault": str(vault)}
    assert settings.settings_path().parent.name == "LakayShelter"
    assert [p.name for p in settings.settings_path().parent.iterdir()] == ["settings.json"]


def test_settings_missing_file_returns_none(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    assert settings.load_last_vault() is None


def test_settings_missing_vault_returns_none(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    settings.save_last_vault(tmp_path / "gone.vault")
    assert settings.load_last_vault() is None


def test_settings_corrupt_file_returns_none(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    p = settings.settings_path()
    p.parent.mkdir(parents=True)
    for content in ("{not json", "[]", '{"last_vault": 5}', '{"last_vault": null}', ""):
        p.write_text(content, encoding="utf-8")
        assert settings.load_last_vault() is None


def test_settings_ignores_extra_keys(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    vault = tmp_path / "a.vault"
    vault.write_bytes(b"x")
    p = settings.settings_path()
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"last_vault": str(vault), "other": 1}), encoding="utf-8")
    assert settings.load_last_vault() == vault


def test_save_ignores_oserror(tmp_path, monkeypatch):
    blocker = tmp_path / "blocker"
    blocker.write_text("file")
    monkeypatch.setenv("APPDATA", str(blocker))  # parent dir cannot be created
    settings.save_last_vault(tmp_path / "a.vault")  # must not raise


def test_settings_path_fallback_without_appdata(tmp_path, monkeypatch):
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert settings.settings_path() == tmp_path / ".lakayshelter" / "settings.json"
